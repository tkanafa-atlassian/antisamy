package org.owasp.validator.html.scan;

import java.io.IOException;
import java.io.InputStream;
import java.io.Writer;
import java.nio.charset.CharsetEncoder;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import org.owasp.validator.html.InternalPolicy;
import org.owasp.validator.html.TagMatcher;
import org.w3c.dom.Attr;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;
import org.xml.sax.Attributes;
import org.xml.sax.SAXException;
import org.xml.sax.ext.DefaultHandler2;
import org.xml.sax.helpers.AttributesImpl;

/**
 * Serializes sanitized HTML fragments and SAX events using AntiSamy's output policy. Instances
 * belong to one scan and must not be shared between threads. This class does not sanitize input.
 */
public class ASHTMLSerializer extends DefaultHandler2 {
  // Elements previously recognized by HTMLdtd.isEmptyTag(...).
  private static final Set<String> EMPTY_TAGS =
      tags("area base basefont br col frame hr img input isindex link meta param");
  // Extra cases from ASHTMLSerializerOld.isSelfClosingTag(...), excluding duplicates above.
  // These literal names historically matched case-sensitively.
  private static final Set<String> ADDITIONAL_SELF_CLOSING_TAGS = tags("embed source track wbr");
  private static final Set<String> PRESERVE_SPACE_TAGS = tags("pre script noscript style textarea");
  private static final Map<String, Set<String>> BOOLEAN_ATTRIBUTES = booleanAttributes();
  // Character-to-name lookup previously provided by HTMLdtd.fromChar(...).
  private static final Map<Integer, String> ENTITY_NAMES_BY_CHARACTER = entities();
  // Previously HTMLdtd.HTMLPublicId and HTMLdtd.HTMLSystemId.
  private static final String HTML_PUBLIC_ID = "-//W3C//DTD HTML 4.01//EN";
  private static final String HTML_SYSTEM_ID = "http://www.w3.org/TR/html4/strict.dtd";

  private final InternalPolicy policy;
  private final HtmlOutputFormat format;
  private final CharsetEncoder encoding;
  private final boolean unicodeEncoding;
  private final TagMatcher allowedEmptyTags;
  private final TagMatcher requireClosingTags;
  private final Layout output;
  private final Deque<ElementState> elements = new ArrayDeque<>();
  private final List<String> pendingMarkup = new ArrayList<>();
  private boolean started;
  private Map<String, String> pendingNamespaceMappings;
  private String doctypePublicId;
  private String doctypeSystemId;
  // Xerces discards its internal-subset buffer when the first HTML element starts.
  private boolean inDtd;

  /** Creates an HTML serializer using explicit output settings and the tag/entity policy. */
  public ASHTMLSerializer(Writer writer, HtmlOutputFormat format, InternalPolicy policy) {
    this.policy = Objects.requireNonNull(policy, "policy");
    this.format = Objects.requireNonNull(format, "format");
    encoding = format.getEncoding().newEncoder();
    unicodeEncoding =
        format.getEncoding().name().startsWith("UTF-")
            || "GB2312".equalsIgnoreCase(format.getEncoding().name());
    allowedEmptyTags = policy.getAllowedEmptyTags();
    requireClosingTags = policy.getRequiresClosingTags();
    output = new Layout(Objects.requireNonNull(writer, "writer"), format);
    reset();
  }

  /** Writes a sanitized DOM fragment without taking ownership of the writer. */
  public void serialize(DocumentFragment fragment) throws IOException {
    Objects.requireNonNull(fragment, "fragment");
    reset();
    writeNode(fragment);
    output.flush();
  }

  private void reset() {
    elements.clear();
    elements.push(new ElementState(null, null, format.isPreserveSpace(), false, null));
    pendingMarkup.clear();
    started = false;
    pendingNamespaceMappings = null;
    doctypePublicId = format.getDoctypePublic();
    doctypeSystemId = format.getDoctypeSystem();
    inDtd = false;
    output.reset();
  }

  private void writeNode(Node node) throws IOException {
    switch (node.getNodeType()) {
      case Node.DOCUMENT_FRAGMENT_NODE:
      case Node.DOCUMENT_NODE:
        for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
          writeNode(child);
        }
        break;
      case Node.ELEMENT_NODE:
        AttributesImpl attributes = new AttributesImpl();
        NamedNodeMap source = node.getAttributes();
        for (int i = 0; i < source.getLength(); i++) {
          Attr attribute = (Attr) source.item(i);
          if (attribute.getSpecified()) {
            attributes.addAttribute("", "", attribute.getName(), "CDATA", attribute.getValue());
          }
        }
        if (openElement(null, null, node.getNodeName(), attributes, !node.hasChildNodes())) {
          for (Node child = node.getFirstChild(); child != null; child = child.getNextSibling()) {
            writeNode(child);
          }
          closeElement();
        }
        break;
      case Node.TEXT_NODE:
        String text = node.getNodeValue();
        if (!output.indenting || current().preserveSpace || !text.trim().isEmpty()) {
          writeCharacters(text);
        }
        break;
      case Node.CDATA_SECTION_NODE:
        writeCdata(node.getNodeValue());
        break;
      case Node.COMMENT_NODE:
        writeComment(node.getNodeValue(), true);
        break;
      case Node.PROCESSING_INSTRUCTION_NODE:
        writeProcessingInstruction(node.getNodeName(), node.getNodeValue());
        break;
      case Node.ENTITY_REFERENCE_NODE:
        writeEntityReference(node.getNodeName());
        break;
      default:
        // The scanner removes unsupported nodes before serialization.
        break;
    }
  }

  @Override
  public void startDocument() {
    reset();
  }

  @Override
  public void endDocument() throws SAXException {
    try {
      if (!inDtd) {
        writePendingMarkup();
      }
      output.flush();
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void startElement(
      String namespaceURI, String localName, String rawName, Attributes attributes)
      throws SAXException {
    try {
      openElement(namespaceURI, localName, rawName, attributes, false);
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void endElement(String namespaceURI, String localName, String rawName)
      throws SAXException {
    try {
      if (isDocumentLevel()) {
        throw new SAXException("No open HTML element");
      }
      closeElement();
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void characters(char[] chars, int start, int length) throws SAXException {
    try {
      writeCharacters(new String(chars, start, length));
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void startPrefixMapping(String prefix, String uri) {
    if (pendingNamespaceMappings == null) {
      // Retain Xerces' URI-to-prefix lookup and namespace declaration iteration order.
      pendingNamespaceMappings = new Hashtable<>();
    }
    pendingNamespaceMappings.put(uri, prefix == null ? "" : prefix);
  }

  @Override
  public void startDTD(String name, String publicId, String systemId) {
    doctypePublicId = publicId;
    doctypeSystemId = systemId;
    inDtd = true;
  }

  @Override
  public void skippedEntity(String name) throws SAXException {
    if (inDtd) {
      return;
    }
    try {
      endCDATA();
      writeEntityReference(name);
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void ignorableWhitespace(char[] chars, int start, int length) throws SAXException {
    try {
      // Xerces completes a pending start tag even when compact output discards the whitespace.
      content();
      if (output.indenting) {
        output.currentIndent = 0;
        output.print(new String(chars, start, length));
      }
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void comment(char[] chars, int start, int length) throws SAXException {
    try {
      writeComment(new String(chars, start, length), false);
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  @Override
  public void processingInstruction(String target, String data) throws SAXException {
    try {
      writeProcessingInstruction(target, data);
    } catch (IOException e) {
      throw new SAXException(e);
    }
  }

  private boolean openElement(
      String namespaceURI,
      String localName,
      String rawName,
      Attributes attributes,
      boolean noChildren)
      throws IOException {
    boolean namespaced = namespaceURI != null && !namespaceURI.isEmpty();
    boolean missingQualifiedName = rawName == null || rawName.isEmpty();
    String name = rawName;
    if (missingQualifiedName) {
      name = localName;
      String prefix = namespaced ? findPrefix(namespaceURI) : null;
      if (prefix != null && !prefix.isEmpty()) {
        name = prefix + ":" + localName;
      }
    }
    Map<String, String> namespaceMappings = pendingNamespaceMappings;
    pendingNamespaceMappings = null;
    String htmlName =
        !namespaced ? name : "http://www.w3.org/1999/xhtml".equals(namespaceURI) ? localName : null;
    if (htmlName != null) {
      htmlName = htmlName.toLowerCase(Locale.ENGLISH);
    }
    ElementState parent = current();
    if (isDocumentLevel()) {
      if (!started) {
        started = true;
        inDtd = false;
        writeDoctype();
        writePendingMarkup();
      }
    } else {
      if (parent.empty) {
        output.print(">");
      }
      if (output.indenting && !parent.preserveSpace && (parent.empty || parent.afterElement)) {
        output.newline();
      }
    }

    output.print("<" + name);
    output.indent();
    if (attributes != null) {
      for (int i = 0; i < attributes.getLength(); i++) {
        String attributeName = attributes.getQName(i).toLowerCase(Locale.ENGLISH);
        String value = attributes.getValue(i);
        output.space();
        output.print(attributeName);
        if (!namespaced
            && !format.isPreserveEmptyAttributes()
            && (value == null || value.isEmpty())) {
          continue;
        }
        Set<String> booleanAttributes = BOOLEAN_ATTRIBUTES.get(htmlName);
        if (namespaced || booleanAttributes == null || !booleanAttributes.contains(attributeName)) {
          output.print("=\"");
          writeEscaped(value == null ? "" : value);
          output.print("\"");
        }
      }
    }

    if (missingQualifiedName && namespaceMappings != null) {
      for (Map.Entry<String, String> mapping : namespaceMappings.entrySet()) {
        output.space();
        output.print(
            "xmlns" + (mapping.getValue().isEmpty() ? "" : ":" + mapping.getValue()) + "=\"");
        writeEscaped(mapping.getKey());
        output.print("\"");
      }
    }

    if (noChildren && EMPTY_TAGS.contains(htmlName)) {
      output.unindent();
      if (isAllowedEmptyTag(name)) {
        writeEmptyClose(name);
      } else {
        output.print(">");
      }
      parent.empty = false;
      parent.afterElement = true;
      if (isDocumentLevel()) {
        output.flush();
      }
      return false;
    }

    ElementState state =
        new ElementState(
            name,
            rawName == null ? "" : rawName,
            parent.preserveSpace || PRESERVE_SPACE_TAGS.contains(htmlName),
            htmlName != null && ("script".equalsIgnoreCase(name) || "style".equalsIgnoreCase(name)),
            namespaceMappings);
    elements.push(state);
    if (htmlName != null && ("a".equalsIgnoreCase(name) || "td".equalsIgnoreCase(name))) {
      output.print(">");
      state.empty = false;
    }
    return true;
  }

  private void closeElement() throws IOException {
    output.unindent();
    ElementState state = elements.pop();
    String name = state.name;
    String htmlName = state.sourceName.toLowerCase(Locale.ENGLISH);
    if (state.empty && isAllowedEmptyTag(state.sourceName)) {
      writeEmptyClose(name);
    } else {
      if (state.empty) {
        output.print(">");
      }
      if (!isOnlyOpeningTag(state.sourceName)) {
        if (output.indenting && !state.preserveSpace && state.afterElement) {
          output.newline();
        }
        output.print("</" + name + ">");
      }
    }
    ElementState parent = current();
    if (!"a".equals(htmlName) && !"td".equals(htmlName)) {
      parent.afterElement = true;
    }
    parent.empty = false;
    if (isDocumentLevel()) {
      output.flush();
    }
  }

  /**
   * Whether an empty element uses the policy's empty-element syntax. Subclasses may disable this
   * shortcut to use ordinary start/end-tag handling for all elements.
   */
  protected boolean isAllowedEmptyTag(String name) {
    return allowedEmptyTags.matches(name);
  }

  /** Whether ordinary end-tag handling omits this element's closing tag. */
  protected boolean isOnlyOpeningTag(String name) {
    String htmlName = name.toLowerCase(Locale.ENGLISH);
    return EMPTY_TAGS.contains(htmlName) && !"frame".equals(htmlName);
  }

  private void writeEmptyClose(String name) throws IOException {
    String htmlName = name.toLowerCase(Locale.ENGLISH);
    if ((EMPTY_TAGS.contains(htmlName) || ADDITIONAL_SELF_CLOSING_TAGS.contains(name))
        && !requireClosingTags.matches(name)) {
      output.print("/>");
    } else {
      output.print("></" + name + ">");
    }
  }

  private String findPrefix(String uri) {
    if (pendingNamespaceMappings != null && pendingNamespaceMappings.containsKey(uri)) {
      return pendingNamespaceMappings.get(uri);
    }
    for (ElementState state : elements) {
      if (state.namespaceMappings != null && state.namespaceMappings.containsKey(uri)) {
        return state.namespaceMappings.get(uri);
      }
    }
    return null;
  }

  private boolean isDocumentLevel() {
    // The stack always contains a sentinel representing the document or fragment.
    return elements.size() == 1;
  }

  private ElementState current() {
    return elements.peek();
  }

  private ElementState content() throws IOException {
    ElementState state = current();
    if (!isDocumentLevel()) {
      if (state.empty) {
        output.print(">");
        state.empty = false;
      }
      state.afterElement = false;
    }
    return state;
  }

  private void writeCharacters(String text) throws IOException {
    ElementState state = content();
    boolean raw = state.rawText;
    int nextIndent = output.nextIndent;
    if (state.preserveSpace) {
      output.nextIndent = 0;
    }
    for (int i = 0; i < text.length(); i++) {
      char ch = text.charAt(i);
      if (!state.preserveSpace
          && (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f')) {
        output.space();
      } else if (raw || (state.preserveSpace && (ch == '\n' || ch == '\r'))) {
        output.print(String.valueOf(ch));
      } else {
        writeEscaped(String.valueOf(ch));
      }
    }
    output.nextIndent = nextIndent;
  }

  private void writeCdata(String value) throws IOException {
    if (value == null) {
      return;
    }
    content();
    output.print("<![CDATA[");
    int nextIndent = output.nextIndent;
    output.nextIndent = 0;
    try {
      for (int i = 0; i < value.length(); i++) {
        char ch = value.charAt(i);
        if (ch == ']' && value.startsWith("]]>", i)) {
          output.print("]]]]><![CDATA[>");
          i += 2;
        } else if (Character.isHighSurrogate(ch)) {
          if (i + 1 == value.length()) {
            throw invalidXmlCharacter(ch);
          }
          char low = value.charAt(++i);
          if (!Character.isLowSurrogate(low)) {
            throw invalidXmlCharacter(low);
          }
          // Xerces emitted supplementary characters as references, even with Unicode encodings.
          writeCdataReference(Character.toCodePoint(ch, low));
        } else if (!isValidXmlCharacter(ch)) {
          throw invalidXmlCharacter(ch);
        } else if (isPrintableCdataCharacter(ch)) {
          output.print(String.valueOf(ch));
        } else {
          writeCdataReference(ch);
        }
      }
    } finally {
      output.nextIndent = nextIndent;
    }
    output.print("]]>");
  }

  private void writeCdataReference(int codePoint) throws IOException {
    output.print("]]>&#x" + Integer.toHexString(codePoint) + ";<![CDATA[");
  }

  private boolean isPrintableCdataCharacter(char ch) {
    return ch == '\t'
        || ch == '\n'
        || ch == '\r'
        || (ch >= 32 && ch != 127 && (unicodeEncoding || encoding.canEncode(ch)));
  }

  private static boolean isValidXmlCharacter(char ch) {
    return ch == '\t'
        || ch == '\n'
        || ch == '\r'
        || (ch >= 0x20 && ch <= 0xD7FF)
        || (ch >= 0xE000 && ch <= 0xFFFD);
  }

  private static IOException invalidXmlCharacter(char ch) {
    return new IOException("The character '" + ch + "' is an invalid XML character");
  }

  private void writeEntityReference(String name) throws IOException {
    content();
    output.print("&" + name + ";");
  }

  private void writeEscaped(String value) throws IOException {
    for (int i = 0; i < value.length(); ) {
      int ch = value.codePointAt(i);
      i += Character.charCount(ch);
      String entity =
          policy.isEntityEncodeIntlCharacters() || Constants.big5CharsToEncode.indexOf(ch) >= 0
              ? ENTITY_NAMES_BY_CHARACTER.get(ch)
              : null;
      if (entity != null) {
        output.print("&" + entity + ";");
      } else if (ch == '\t'
          || ch == '\n'
          || ch == '\r'
          || (ch >= 32 && ch != 127 && (unicodeEncoding || encoding.canEncode((char) ch)))) {
        output.print(new String(Character.toChars(ch)));
      } else {
        output.print("&#x" + Integer.toHexString(ch) + ";");
      }
    }
  }

  private void writeComment(String value, boolean dom) throws IOException {
    // The historical DOM override emits root comments even when omitComments is set.
    if (dom && isDocumentLevel()) {
      output.print("<!--" + value + "-->");
      return;
    }
    if (format.isOmitComments()) {
      return;
    }
    int end = value.indexOf("-->");
    String markup = "<!--" + (end < 0 ? value : value.substring(0, end)) + "-->";
    if (isDocumentLevel()) {
      pendingMarkup.add(markup);
      return;
    }
    ElementState state = content();
    if (output.indenting && !state.preserveSpace) {
      output.newline();
    }
    output.print(markup);
  }

  private void writeDoctype() throws IOException {
    if (format.isOmitDocumentType()) {
      return;
    }
    String publicId = doctypePublicId;
    String systemId = doctypeSystemId;
    if (publicId == null && systemId == null) {
      publicId = HTML_PUBLIC_ID;
      systemId = HTML_SYSTEM_ID;
    }
    if (publicId != null) {
      output.print("<!DOCTYPE HTML PUBLIC ");
      writeDoctypeId(publicId);
      if (systemId != null) {
        if (output.indenting) {
          output.newline();
          output.print("                      ");
        } else {
          output.print(" ");
        }
        writeDoctypeId(systemId);
      }
    } else {
      output.print("<!DOCTYPE HTML SYSTEM ");
      writeDoctypeId(systemId);
    }
    output.print(">");
    output.newline();
  }

  private void writeDoctypeId(String value) throws IOException {
    output.print("\"");
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      output.print(
          ch == '"' || ch < 32 || ch > 127 ? "%" + Integer.toHexString(ch) : String.valueOf(ch));
    }
    output.print("\"");
  }

  /**
   * Retains legacy ordering for top-level SAX comments and processing instructions: leading markup
   * follows the doctype, and later markup is emitted at endDocument. DOM root comments bypass this
   * queue. Like Xerces, DOM fragment serialization only drains queued PIs before the first element;
   * it does not flush a remaining PI queue at the end of the fragment.
   */
  private void writePendingMarkup() throws IOException {
    for (String markup : pendingMarkup) {
      output.print(markup);
      if (output.indenting) {
        output.newline();
      }
    }
    pendingMarkup.clear();
  }

  private void writeProcessingInstruction(String target, String data) throws IOException {
    ElementState state = content();
    String instruction =
        "<?"
            + beforePiTerminator(target)
            + (data == null ? "" : " " + beforePiTerminator(data))
            + "?>";
    if (isDocumentLevel()) {
      pendingMarkup.add(instruction);
    } else {
      output.indent();
      output.print(instruction);
      output.unindent();
      if (output.indenting) {
        state.afterElement = true;
      }
    }
  }

  private static String beforePiTerminator(String value) {
    int end = value.indexOf("?>");
    return end < 0 ? value : value.substring(0, end);
  }

  private static Set<String> tags(String names) {
    return Collections.unmodifiableSet(new HashSet<>(Arrays.asList(names.split(" "))));
  }

  private static Map<String, Set<String>> booleanAttributes() {
    Map<String, Set<String>> result = new HashMap<>();
    for (String entry :
        new String[] {
          "button:disabled",
          "dir:compact",
          "dl:compact",
          "frame:noresize",
          "hr:noshade",
          "image:ismap",
          "input:defaultchecked checked readonly disabled",
          "link:link",
          "menu:compact",
          "object:declare",
          "ol:compact",
          "optgroup:disabled",
          "option:default-selected selected disabled",
          "script:defer",
          "select:multiple disabled",
          "style:disabled",
          "td:nowrap",
          "th:nowrap",
          "textarea:disabled readonly",
          "ul:compact"
        }) {
      String[] parts = entry.split(":", 2);
      result.put(parts[0], tags(parts[1]));
    }
    return Collections.unmodifiableMap(result);
  }

  private static Map<Integer, String> entities() {
    Properties names = new Properties();
    try (InputStream source =
        ASHTMLSerializer.class.getResourceAsStream("html-entities.properties")) {
      if (source == null) {
        throw new IllegalStateException("Missing HTML entity definitions");
      }
      names.load(source);
    } catch (IOException e) {
      throw new IllegalStateException("Cannot load HTML entity definitions", e);
    }
    Map<Integer, String> result = new HashMap<>();
    for (String codePoint : names.stringPropertyNames()) {
      result.put(Integer.parseInt(codePoint), names.getProperty(codePoint));
    }
    return Collections.unmodifiableMap(result);
  }

  private static final class ElementState {
    private final String name;
    // Legacy closing-tag policy uses the supplied QName, even when it was omitted and
    // reconstructed.
    private final String sourceName;
    private final boolean preserveSpace;
    private final boolean rawText;
    private final Map<String, String> namespaceMappings;
    private boolean empty = true;
    private boolean afterElement;

    private ElementState(
        String name,
        String sourceName,
        boolean preserveSpace,
        boolean rawText,
        Map<String, String> namespaceMappings) {
      this.name = name;
      this.sourceName = sourceName;
      this.preserveSpace = preserveSpace;
      this.rawText = rawText;
      this.namespaceMappings = namespaceMappings;
    }
  }

  /** Buffers at most a line and a word, retaining streaming output with configurable layout. */
  private static final class Layout {
    private final Writer writer;
    private final HtmlOutputFormat format;
    private final boolean indenting;
    private final StringBuilder line = new StringBuilder();
    private final StringBuilder word = new StringBuilder();
    private int spaces;
    private int currentIndent;
    private int nextIndent;

    private Layout(Writer writer, HtmlOutputFormat format) {
      this.writer = writer;
      this.format = format;
      this.indenting = format.isIndenting();
    }

    private void reset() {
      line.setLength(0);
      word.setLength(0);
      spaces = 0;
      currentIndent = 0;
      nextIndent = 0;
    }

    private void print(String text) throws IOException {
      if (indenting) {
        word.append(text);
      } else {
        writer.write(text);
      }
    }

    private void space() throws IOException {
      if (!indenting) {
        writer.write(' ');
        return;
      }
      if (word.length() > 0) {
        if (format.getLineWidth() > 0
            && currentIndent + line.length() + spaces + word.length() > format.getLineWidth()) {
          writeLine();
          writer.write(indenting ? format.getLineSeparator() : "\n");
        }
        appendWord();
      }
      spaces++;
    }

    private void appendWord() {
      if (word.length() > 0) {
        while (spaces > 0) {
          line.append(' ');
          spaces--;
        }
        line.append(word);
        word.setLength(0);
      }
    }

    private void newline() throws IOException {
      if (indenting) {
        appendWord();
        writeLine();
      }
      writer.write(indenting ? format.getLineSeparator() : "\n");
    }

    private void writeLine() throws IOException {
      if (line.length() > 0) {
        int indentation =
            format.getLineWidth() > 0
                ? Math.min(currentIndent, format.getLineWidth() / 2)
                : currentIndent;
        for (int i = 0; i < indentation; i++) {
          writer.write(' ');
        }
        writer.write(line.toString());
        line.setLength(0);
        spaces = 0;
        currentIndent = nextIndent;
      }
    }

    private void indent() {
      if (indenting) {
        nextIndent += format.getIndent();
      }
    }

    private void unindent() {
      nextIndent = Math.max(0, nextIndent - format.getIndent());
      if (line.length() + word.length() + spaces == 0) {
        currentIndent = nextIndent;
      }
    }

    private void flush() throws IOException {
      if (indenting && (line.length() > 0 || word.length() > 0)) {
        newline();
      }
      writer.flush();
    }
  }
}

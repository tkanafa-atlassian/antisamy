package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilderFactory;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.Policy;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.AttributesImpl;

/** Protects CDATA encoding, XML character validation, and DOM node boundaries. */
public class ASHTMLSerializerCdataTest {
  private TestPolicy policy;
  private Document document;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
    document = new DocumentImpl();
  }

  @Test
  public void asciiWriterPreservesUnrepresentableCdataCharacters() throws Exception {
    String text = "é € 中 \uD83D\uDE00";
    String result = serializeToBytes(text, StandardCharsets.US_ASCII);
    assertEquals(
        "<div><![CDATA[]]>&#xe9;<![CDATA[ ]]>&#x20ac;<![CDATA[ ]]>&#x4e2d;"
            + "<![CDATA[ ]]>&#x1f600;<![CDATA[]]></div>",
        result);
    assertEquals(text, parsedText(result));
  }

  @Test
  public void latin1WriterKeepsRepresentableCharactersAndReferencesTheOthers() throws Exception {
    String text = "é €";
    String result = serializeToBytes(text, StandardCharsets.ISO_8859_1);
    assertEquals("<div><![CDATA[é ]]>&#x20ac;<![CDATA[]]></div>", result);
    assertEquals(text, parsedText(result));
  }

  @Test
  public void supplementaryCharactersUseLegacyReferencesAtUnicodeRangeBoundaries()
      throws Exception {
    for (int codePoint : new int[] {0x10000, 0x1F600, 0x10FFFF}) {
      String text = new String(Character.toChars(codePoint));
      String result = serialize(text, format(StandardCharsets.UTF_8, false), policy);
      assertEquals(
          "<div><![CDATA[]]>&#x" + Integer.toHexString(codePoint) + ";<![CDATA[]]></div>",
          result);
      assertEquals(text, parsedText(result));
    }
  }

  @Test
  public void cdataIgnoresTheInternationalEntityEncodingPolicy() throws Exception {
    for (boolean encode : new boolean[] {false, true}) {
      TestPolicy configured =
          policy.cloneWithDirective(Policy.ENTITY_ENCODE_INTL_CHARS, Boolean.toString(encode));
      assertEquals(
          "<div><![CDATA[é © <& ]]>&#x1f600;<![CDATA[]]></div>",
          serialize("é © <& \uD83D\uDE00", format(StandardCharsets.UTF_8, false), configured));
    }
  }

  @Test
  public void retainsCdataWhitespaceAndMarkupLiterallyWithAndWithoutIndentation() throws Exception {
    String text = "first\t\n\r <b> & \" second";
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(
          "<div><![CDATA[" + text + "]]></div>" + (indent ? "\n" : ""),
          serialize(text, format(StandardCharsets.UTF_8, indent), policy));
    }
  }

  @Test
  public void splitsEmbeddedCdataTerminatorsWithoutChangingTheText() throws Exception {
    String result = serialize("first]]>second", format(StandardCharsets.UTF_8, false), policy);
    assertEquals("<div><![CDATA[first]]]]><![CDATA[>second]]></div>", result);
    assertEquals("first]]>second", parsedText(result));
  }

  @Test
  public void retainsEmptyCdataSections() throws Exception {
    assertEquals(
        "<div><![CDATA[]]></div>",
        serialize("", format(StandardCharsets.UTF_8, false), policy));
  }

  @Test
  public void ignoresNullCdataLikeTheLegacySerializer() throws Exception {
    assertEquals("<div></div>", serialize(null, format(StandardCharsets.UTF_8, false), policy));
  }

  @Test
  public void writesDelAsAReferenceOutsideCdata() throws Exception {
    String result = serialize("before\u007fafter", format(StandardCharsets.UTF_8, false), policy);
    assertEquals("<div><![CDATA[before]]>&#x7f;<![CDATA[after]]></div>", result);
    assertEquals("before\u007fafter", parsedText(result));
  }

  @Test
  public void allowsValidBmpBoundaryCharacters() throws Exception {
    String text = new String(new char[] {0x20, 0xD7FF, 0xE000, 0xFFFD});
    assertEquals(
        "<div><![CDATA[" + text + "]]></div>",
        serialize(text, format(StandardCharsets.UTF_8, false), policy));
  }

  @Test
  public void rejectsInvalidXmlCharactersInCdata() throws Exception {
    for (int invalid : new int[] {0x0, 0x1, 0xB, 0x1F, 0xFFFE, 0xFFFF}) {
      assertInvalid("before" + (char) invalid + "after", (char) invalid);
    }
  }

  @Test
  public void rejectsMalformedSurrogatePairsWithTheLegacyErrorCharacter() throws Exception {
    assertInvalid("x\uD800", '\uD800');
    assertInvalid("x\uDC00", '\uDC00');
    assertInvalid("x\uD800y", 'y');
    assertInvalid("x\uD800\uD800", '\uD800');
    assertInvalid("x\uDC00\uD800", '\uDC00');
  }

  @Test
  public void doesNotCombineSurrogatesAcrossSeparateCdataNodes() {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.appendChild(document.createCDATASection("\uD800"));
    div.appendChild(document.createCDATASection("\uDC00"));
    fragment.appendChild(div);
    ASHTMLSerializer serializer =
        new ASHTMLSerializer(new StringWriter(), format(StandardCharsets.UTF_8, false), policy);
    assertThrows(IOException.class, () -> serializer.serialize(fragment));
  }

  @Test
  public void closesCdataBeforeFollowingElementsAndEntityReferences() throws Exception {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.appendChild(document.createCDATASection("one"));
    Element bold = document.createElement("b");
    bold.appendChild(document.createTextNode("two"));
    div.appendChild(bold);
    div.appendChild(document.createEntityReference("amp"));
    fragment.appendChild(div);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(StandardCharsets.UTF_8, false), policy).serialize(fragment);
    assertEquals("<div><![CDATA[one]]><b>two</b>&amp;</div>", output.toString());
    assertEquals("onetwo&", parsedText(output.toString()));
  }

  @Test
  public void saxCdataCallbacksContinueToUseHtmlTextEscaping() throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer =
        new ASHTMLSerializer(output, format(StandardCharsets.UTF_8, false), policy);
    serializer.startDocument();
    serializer.startElement("", "div", "div", new AttributesImpl());
    serializer.startCDATA();
    char[] text = "a <b> & é \uD83D\uDE00".toCharArray();
    serializer.characters(text, 0, text.length);
    serializer.endCDATA();
    serializer.endElement("", "div", "div");
    serializer.endDocument();
    assertEquals("<div>a &lt;b&gt; &amp; é \uD83D\uDE00</div>", output.toString());
  }

  private void assertInvalid(String text, char invalidCharacter) {
    IOException failure =
        assertThrows(
            IOException.class,
            () -> serialize(text, format(StandardCharsets.UTF_8, false), policy));
    assertEquals(
        "The character '" + invalidCharacter + "' is an invalid XML character", failure.getMessage());
  }

  private String serialize(String text, HtmlOutputFormat format, TestPolicy configured)
      throws IOException {
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format, configured).serialize(fragment(text));
    return output.toString();
  }

  private String serializeToBytes(String text, Charset charset) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (Writer output = new OutputStreamWriter(bytes, charset)) {
      new ASHTMLSerializer(output, format(charset, false), policy).serialize(fragment(text));
    }
    return new String(bytes.toByteArray(), charset);
  }

  private DocumentFragment fragment(String text) {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.appendChild(document.createCDATASection(text));
    fragment.appendChild(div);
    return fragment;
  }

  private HtmlOutputFormat format(Charset charset, boolean indent) {
    return HtmlOutputFormat.builder()
        .encoding(charset)
        .omitDocumentType(true)
        .preserveEmptyAttributes(true)
        .indent(indent ? 2 : 0)
        .build();
  }

  private String parsedText(String xml) throws Exception {
    return DocumentBuilderFactory.newInstance()
        .newDocumentBuilder()
        .parse(new InputSource(new StringReader(xml)))
        .getDocumentElement()
        .getTextContent();
  }
}

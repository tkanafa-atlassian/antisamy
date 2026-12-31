package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.AttributesImpl;

/** PI output captured from the Xerces-based ASHTMLSerializer before replacing its implementation. */
public class ASHTMLSerializerProcessingInstructionTest {
  private TestPolicy policy;
  private Document document;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
    document = new DocumentImpl();
  }

  @Test
  public void saxTruncatesTargetsAndDataAndDistinguishesNullFromEmptyData() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(
          "<div><?null?><?empty ?><?test one?>" + (indent ? "\n</div>\n" : "</div>"),
          sax(
              format(indent, true),
              serializer -> {
                serializer.startElement("", "div", "div", new AttributesImpl());
                serializer.processingInstruction("null", null);
                serializer.processingInstruction("empty", "");
                serializer.processingInstruction("test?>ignored", "one?>two");
                serializer.endElement("", "div", "div");
              }));
    }
  }

  @Test
  public void domTruncatesDataAndDistinguishesNullFromEmptyData() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(
          "<div><?null?><?empty ?><?test one?>" + (indent ? "\n</div>\n" : "</div>"),
          dom(
              format(indent, true),
              fragment -> {
                Element div = document.createElement("div");
                div.appendChild(document.createProcessingInstruction("null", null));
                div.appendChild(document.createProcessingInstruction("empty", ""));
                div.appendChild(document.createProcessingInstruction("test", "one?>two"));
                fragment.appendChild(div);
              }));
    }
  }

  @Test
  public void leadingInstructionsFollowTheDoctypeInDomAndSax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      for (boolean omitDoctype : new boolean[] {false, true}) {
        HtmlOutputFormat format = format(indent, omitDoctype);
        String newline = indent ? "\n" : "";
        String expected =
            (omitDoctype ? "" : doctype(indent))
                + "<?test data?>"
                + newline
                + "<div>one</div>"
                + newline;
        assertEquals(
            expected,
            sax(
                format,
                serializer -> {
                  serializer.processingInstruction("test", "data");
                  saxElement(serializer, "one");
                }));
        assertEquals(
            expected,
            dom(
                format,
                fragment -> {
                  fragment.appendChild(document.createProcessingInstruction("test", "data"));
                  domElement(fragment, "one");
                }));
      }
    }
  }

  @Test
  public void saxQueuesInstructionsBetweenRootsAndAfterTheLastRootUntilEndDocument()
      throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      StringWriter output = new StringWriter();
      ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(indent, true), policy);
      String newline = indent ? "\n" : "";
      serializer.startDocument();
      saxElement(serializer, "one");
      serializer.processingInstruction("test", "data");
      assertEquals("<div>one</div>" + newline, output.toString());
      saxElement(serializer, "two");
      serializer.processingInstruction("last", "done");
      serializer.endDocument();
      assertEquals(
          "<div>one</div>"
              + newline
              + "<div>two</div>"
              + newline
              + "<?test data?>"
              + newline
              + "<?last done?>"
              + newline,
          output.toString());
    }
  }

  @Test
  public void saxFlushesPiOnlyInputWithoutAddingADoctype() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      StringWriter output = new StringWriter();
      ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(indent, false), policy);
      serializer.startDocument();
      serializer.processingInstruction("test", "data");
      assertEquals("", output.toString());
      serializer.endDocument();
      assertEquals("<?test data?>" + (indent ? "\n" : ""), output.toString());
    }
  }

  @Test
  public void saxRetainsTheRelativeOrderOfQueuedCommentsAndInstructions() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      String newline = indent ? "\n" : "";
      assertEquals(
          String.join(
                  newline,
                  "<!--before-->",
                  "<?first a?>",
                  "<div>one</div>",
                  "<div>two</div>",
                  "<!--between-->",
                  "<?second b?>",
                  "<!--after-->")
              + newline,
          sax(
              format(indent, true),
              serializer -> {
                saxComment(serializer, "before");
                serializer.processingInstruction("first", "a");
                saxElement(serializer, "one");
                saxComment(serializer, "between");
                serializer.processingInstruction("second", "b");
                saxElement(serializer, "two");
                saxComment(serializer, "after");
              }));
    }
  }

  @Test
  public void omittingCommentsDoesNotOmitInstructions() throws Exception {
    HtmlOutputFormat format =
        HtmlOutputFormat.builder().omitDocumentType(true).omitComments(true).build();
    assertEquals(
        "<?test data?><div>one</div>",
        sax(
            format,
            serializer -> {
              saxComment(serializer, "before");
              serializer.processingInstruction("test", "data");
              saxElement(serializer, "one");
              saxComment(serializer, "after");
            }));
  }

  @Test
  public void instructionsInsideElementsRetainLegacyIndentationForDomAndSax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      String expected =
          indent
              ? "<div>one<?test data?>\n  <b>two</b>\n</div>\n"
              : "<div>one<?test data?><b>two</b></div>";
      assertEquals(
          expected,
          sax(
              format(indent, true),
              serializer -> {
                serializer.startElement("", "div", "div", new AttributesImpl());
                serializer.characters("one".toCharArray(), 0, 3);
                serializer.processingInstruction("test", "data");
                serializer.startElement("", "b", "b", new AttributesImpl());
                serializer.characters("two".toCharArray(), 0, 3);
                serializer.endElement("", "b", "b");
                serializer.endElement("", "div", "div");
              }));
      assertEquals(
          expected,
          dom(
              format(indent, true),
              fragment -> {
                Element div = document.createElement("div");
                div.appendChild(document.createTextNode("one"));
                div.appendChild(document.createProcessingInstruction("test", "data"));
                Element bold = document.createElement("b");
                bold.appendChild(document.createTextNode("two"));
                div.appendChild(bold);
                fragment.appendChild(div);
              }));
    }
  }

  @Test
  public void domRootCommentsRemainImmediateWhileLeadingInstructionsAreQueued() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      String newline = indent ? "\n" : "";
      assertEquals(
          "<!--before--><?first a?>"
              + newline
              + "<div>one</div>"
              + newline
              + "<!--between--><div>two</div>"
              + newline
              + "<!--after-->"
              + newline,
          dom(
              format(indent, true),
              fragment -> {
                fragment.appendChild(document.createComment("before"));
                fragment.appendChild(document.createProcessingInstruction("first", "a"));
                domElement(fragment, "one");
                fragment.appendChild(document.createComment("between"));
                fragment.appendChild(document.createProcessingInstruction("second", "b"));
                domElement(fragment, "two");
                fragment.appendChild(document.createComment("after"));
              }));
    }
  }

  @Test
  public void domFragmentDoesNotFlushPiOnlyInputOrInstructionsAfterTheFirstRoot() throws Exception {
    // Xerces only drained its pre-root queue when writing the first element in a DocumentFragment.
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(
          "",
          dom(
              format(indent, false),
              fragment ->
                  fragment.appendChild(document.createProcessingInstruction("test", "data"))));
      String newline = indent ? "\n" : "";
      assertEquals(
          "<div>one</div>" + newline + "<div>two</div>" + newline,
          dom(
              format(indent, true),
              fragment -> {
                domElement(fragment, "one");
                fragment.appendChild(document.createProcessingInstruction("test", "data"));
                domElement(fragment, "two");
                fragment.appendChild(document.createProcessingInstruction("last", "done"));
              }));
    }
  }

  @Test
  public void serializerReuseDiscardsPendingInstructionsFromThePreviousFragment() throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(false, true), policy);
    DocumentFragment first = document.createDocumentFragment();
    first.appendChild(document.createProcessingInstruction("old", "data"));
    serializer.serialize(first);
    assertEquals("", output.toString());
    DocumentFragment second = document.createDocumentFragment();
    domElement(second, "one");
    serializer.serialize(second);
    assertEquals("<div>one</div>", output.toString());
  }

  @Test
  public void saxReportsQueuedInstructionWriteFailuresAtEndDocument() throws Exception {
    Writer output =
        new Writer() {
          @Override
          public void write(char[] chars, int start, int length) throws IOException {
            throw new IOException("PI write failed");
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(false, true), policy);
    serializer.startDocument();
    serializer.processingInstruction("test", "data");
    SAXException failure = assertThrows(SAXException.class, serializer::endDocument);
    assertEquals("PI write failed", failure.getCause().getMessage());
  }

  private String sax(HtmlOutputFormat format, SaxEvents events) throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format, policy);
    serializer.startDocument();
    events.write(serializer);
    serializer.endDocument();
    return output.toString();
  }

  private String dom(HtmlOutputFormat format, DomEvents events) throws Exception {
    StringWriter output = new StringWriter();
    DocumentFragment fragment = document.createDocumentFragment();
    events.write(fragment);
    new ASHTMLSerializer(output, format, policy).serialize(fragment);
    return output.toString();
  }

  private HtmlOutputFormat format(boolean indent, boolean omitDoctype) {
    return HtmlOutputFormat.builder()
        .omitDocumentType(omitDoctype)
        .preserveEmptyAttributes(true)
        .indent(indent ? 2 : 0)
        .build();
  }

  private String doctype(boolean indent) {
    return "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\""
        + (indent ? "\n                      " : " ")
        + "\"http://www.w3.org/TR/html4/strict.dtd\">\n";
  }

  private void saxElement(ASHTMLSerializer serializer, String text) throws SAXException {
    serializer.startElement("", "div", "div", new AttributesImpl());
    serializer.characters(text.toCharArray(), 0, text.length());
    serializer.endElement("", "div", "div");
  }

  private void saxComment(ASHTMLSerializer serializer, String text) throws SAXException {
    serializer.comment(text.toCharArray(), 0, text.length());
  }

  private void domElement(DocumentFragment fragment, String text) {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode(text));
    fragment.appendChild(div);
  }

  private interface SaxEvents {
    void write(ASHTMLSerializer serializer) throws SAXException;
  }

  private interface DomEvents {
    void write(DocumentFragment fragment);
  }
}

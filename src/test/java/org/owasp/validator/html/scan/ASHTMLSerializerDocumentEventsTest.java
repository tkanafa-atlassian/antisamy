package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.StringWriter;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.AttributesImpl;

/** DTD and comment corner cases previously handled by Xerces. */
public class ASHTMLSerializerDocumentEventsTest {
  private TestPolicy policy;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
  }

  @Test
  public void dtdEventsOverrideConfiguredIdentifiers() throws Exception {
    HtmlOutputFormat format =
        HtmlOutputFormat.builder().doctype("configured", "configured.dtd").build();
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"event-public\" \"event.dtd\">\n<div></div>",
        serialize(
            format,
            serializer -> {
              serializer.startDTD("ignored-name", "event-public", "event.dtd");
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void dtdEventsSupportSystemOnlyAndPublicOnlyIdentifiers() throws Exception {
    assertEquals(
        "<!DOCTYPE HTML SYSTEM \"event.dtd\">\n<div></div>",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", null, "event.dtd");
              serializer.endDTD();
              element(serializer);
            }));
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"event-public\">\n<div></div>",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", "event-public", null);
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void nullDtdIdentifiersRestoreTheDefaultDoctype() throws Exception {
    HtmlOutputFormat format =
        HtmlOutputFormat.builder().doctype("configured", "configured.dtd").build();
    assertEquals(
        defaultDoctype() + "<div></div>",
        serialize(
            format,
            serializer -> {
              serializer.startDTD("html", null, null);
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void omitDoctypeStillAppliesToDtdEvents() throws Exception {
    assertEquals(
        "<div></div>",
        serialize(
            compact(),
            serializer -> {
              serializer.startDTD("html", "event-public", "event.dtd");
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void dtdOnlyInputDoesNotEmitADoctypeWithoutAnElement() throws Exception {
    assertEquals(
        "",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", "event-public", "event.dtd");
              serializer.endDTD();
            }));
  }

  @Test
  public void internalSubsetDeclarationsAndSkippedDtdEntitiesAreNotWrittenAsHtml()
      throws Exception {
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"event-public\" \"event.dtd\">\n<div></div>",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", "event-public", "event.dtd");
              serializer.elementDecl("div", "(#PCDATA)");
              serializer.attributeDecl("div", "id", "CDATA", "#IMPLIED", null);
              serializer.internalEntityDecl("custom", "replacement");
              serializer.skippedEntity("%external");
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void doctypePrecedesQueuedCommentsAndProcessingInstructions() throws Exception {
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"event-public\" \"event.dtd\">\n"
            + "<!--before--><?test data?><div></div>",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", "event-public", "event.dtd");
              comment(serializer, "before");
              serializer.processingInstruction("test", "data");
              serializer.endDTD();
              element(serializer);
            }));
  }

  @Test
  public void dtdIdentifiersAreResetBetweenScans() throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer =
        new ASHTMLSerializer(output, HtmlOutputFormat.builder().build(), policy);
    serializer.startDocument();
    serializer.startDTD("html", "event-public", "event.dtd");
    serializer.endDTD();
    element(serializer);
    serializer.endDocument();
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"event-public\" \"event.dtd\">\n<div></div>", output.toString());
    output.getBuffer().setLength(0);
    serializer.startDocument();
    element(serializer);
    serializer.endDocument();
    // Keep the new serializer's per-document reset; Xerces suppressed the second doctype entirely.
    assertEquals(defaultDoctype() + "<div></div>", output.toString());
  }

  @Test
  public void queuedCommentsTruncateEmbeddedTerminatorsBeforeAndAfterRoots() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      String newline = indent ? "\n" : "";
      HtmlOutputFormat format =
          HtmlOutputFormat.builder().omitDocumentType(true).indent(indent ? 2 : 0).build();
      assertEquals(
          "<!--before-->" + newline + "<div></div>" + newline + "<!--after-->" + newline,
          serialize(
              format,
              serializer -> {
                comment(serializer, "before-->discarded");
                element(serializer);
                comment(serializer, "after-->discarded");
              }));
    }
  }

  @Test
  public void malformedCommentSlicesRetainTheirBoundsAndQueueOrder() throws Exception {
    assertEquals(
        "<!--kept--><?test data?><div></div>",
        serialize(
            compact(),
            serializer -> {
              char[] data = "xxkept-->discardedyy".toCharArray();
              serializer.comment(data, 2, data.length - 4);
              serializer.processingInstruction("test", "data");
              element(serializer);
            }));
  }

  @Test
  public void commentOmissionStillAppliesToMalformedComments() throws Exception {
    HtmlOutputFormat format =
        HtmlOutputFormat.builder().omitDocumentType(true).omitComments(true).build();
    assertEquals(
        "<div></div>",
        serialize(
            format,
            serializer -> {
              comment(serializer, "before-->discarded");
              element(serializer);
              comment(serializer, "after-->discarded");
            }));
  }

  @Test
  public void domRootCommentsRetainTheLegacyDirectEmissionOverride() throws Exception {
    Document document = new DocumentImpl();
    DocumentFragment fragment = document.createDocumentFragment();
    fragment.appendChild(document.createComment("before-->tail"));
    fragment.appendChild(document.createElement("div"));
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, compact(), policy).serialize(fragment);
    // The historical DOM override bypasses SAX comment truncation and queueing.
    assertEquals("<!--before-->tail--><div></div>", output.toString());
  }

  @Test
  public void dtdOnlyCommentsAndInstructionsDoNotLeakFromTheInternalSubset() throws Exception {
    assertEquals(
        "",
        serialize(
            HtmlOutputFormat.builder().build(),
            serializer -> {
              serializer.startDTD("html", null, "event.dtd");
              comment(serializer, "internal");
              serializer.processingInstruction("test", "data");
              serializer.endDTD();
            }));
  }

  @Test
  public void unmatchedEndEventsFailWithASaxException() {
    ASHTMLSerializer serializer = new ASHTMLSerializer(new StringWriter(), compact(), policy);
    serializer.startDocument();
    SAXException failure =
        assertThrows(SAXException.class, () -> serializer.endElement("", "div", "div"));
    assertEquals("No open HTML element", failure.getMessage());
  }

  @Test
  public void mismatchedEndEventsDoNotProduceXercesUnbalancedMarkup() throws Exception {
    // Malformed SAX input previously produced <br></div>. Keep the new serializer's stack-based
    // closing behavior rather than reproducing that corruption for compatibility.
    assertEquals(
        "<br/>",
        serialize(
            compact(),
            serializer -> {
              serializer.startElement("", "br", "br", new AttributesImpl());
              serializer.endElement("", "div", "div");
            }));
  }

  private String serialize(HtmlOutputFormat format, SaxEvents events) throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format, policy);
    serializer.startDocument();
    events.write(serializer);
    serializer.endDocument();
    return output.toString();
  }

  private HtmlOutputFormat compact() {
    return HtmlOutputFormat.builder().omitDocumentType(true).build();
  }

  private String defaultDoctype() {
    return "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\" "
        + "\"http://www.w3.org/TR/html4/strict.dtd\">\n";
  }

  private void element(ASHTMLSerializer serializer) throws SAXException {
    serializer.startElement("", "div", "div", new AttributesImpl());
    serializer.endElement("", "div", "div");
  }

  private void comment(ASHTMLSerializer serializer, String value) throws SAXException {
    serializer.comment(value.toCharArray(), 0, value.length());
  }

  private interface SaxEvents {
    void write(ASHTMLSerializer serializer) throws SAXException;
  }
}

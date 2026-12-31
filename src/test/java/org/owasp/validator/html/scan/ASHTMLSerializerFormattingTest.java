package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;

import java.io.StringWriter;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.xml.sax.helpers.AttributesImpl;

/** Output snapshots verified against Xerces for line wrapping and indentation boundaries. */
public class ASHTMLSerializerFormattingTest {
  private TestPolicy policy;
  private Document document;
  private DocumentFragment fragment;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
    document = new DocumentImpl();
    fragment = document.createDocumentFragment();
  }

  @Test
  public void disablingLineWrappingAlsoDisablesTheIndentationCap() throws Exception {
    nestedDivs();
    assertEquals(
        "<div>\r\n  <div>\r\n    <div>\r\n      <div>value</div>\r\n"
            + "    </div>\r\n  </div>\r\n</div>\r\n",
        serialize(2, 0));
  }

  @Test
  public void deepIndentationIsCappedAtHalfTheLineWidth() throws Exception {
    nestedDivs();
    assertEquals(
        "<div>\r\n      <div>\r\n      <div>\r\n      <div>value</div>\r\n"
            + "      </div>\r\n      </div>\r\n</div>\r\n",
        serialize(10, 12));
  }

  @Test
  public void oversizedTokensAreNeverSplitToMeetTheLineWidth() throws Exception {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode("abcdefghijklmnop next"));
    fragment.appendChild(div);
    // Legacy wrapping inserts a leading line break when the first token already exceeds the width.
    assertEquals("\r\n<div>abcdefghijklmnop next</div>\r\n", serialize(2, 12));
  }

  @Test
  public void wrappingMixedContentKeepsWhitespaceAroundAnchors() throws Exception {
    Element paragraph = document.createElement("p");
    paragraph.appendChild(document.createTextNode("before "));
    Element anchor = document.createElement("a");
    anchor.appendChild(document.createTextNode("link"));
    paragraph.appendChild(anchor);
    paragraph.appendChild(document.createTextNode(" after"));
    fragment.appendChild(paragraph);
    assertEquals("<p>before\r\n  <a>link</a> after</p>\r\n", serialize(2, 12));
  }

  @Test
  public void wrappingKeepsConsecutiveAndTrailingSpaces() throws Exception {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode("one  two  "));
    fragment.appendChild(div);
    assertEquals("<div>one\r\n  two  </div>\r\n", serialize(2, 12));
  }

  @Test
  public void compactOutputUsesTheLegacyDoctypeNewlineDespiteACustomSeparator() throws Exception {
    fragment.appendChild(document.createElement("div"));
    HtmlOutputFormat format = HtmlOutputFormat.builder().lineSeparator("\r\n").build();
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format, policy).serialize(fragment);
    assertEquals(
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\" "
            + "\"http://www.w3.org/TR/html4/strict.dtd\">\n<div></div>",
        output.toString());
  }

  @Test
  public void exactLineWidthDoesNotWrapUntilTheLimitIsExceeded() throws Exception {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode("a b c"));
    fragment.appendChild(div);
    assertEquals("<div>a b c</div>\r\n", serialize(2, 8));
    assertEquals("<div>a\r\n  b c</div>\r\n", serialize(2, 7));
  }

  @Test
  public void compactOutputDoesNotWrapEvenWithANarrowLineWidth() throws Exception {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode("one two"));
    fragment.appendChild(div);
    assertEquals("<div>one two</div>", serialize(0, 1));
  }

  @Test
  public void whitespaceOnlyDomNodesAreOmittedUnlessSpaceIsPreserved() throws Exception {
    Element div = document.createElement("div");
    div.appendChild(document.createTextNode(" \t\n "));
    Element span = document.createElement("span");
    span.appendChild(document.createTextNode("value"));
    div.appendChild(span);
    fragment.appendChild(div);
    assertEquals("<div>\r\n  <span>value</span>\r\n</div>\r\n", serialize(2, 72));
    HtmlOutputFormat format = formatted().preserveSpace(true).build();
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format, policy).serialize(fragment);
    assertEquals("<div> \t\n <span>value</span></div>\r\n", output.toString());
  }

  @Test
  public void saxWhitespaceCharactersRemainContentDuringFormatting() throws Exception {
    // Unlike whitespace-only DOM nodes, SAX character callbacks are not discarded.
    assertEquals(
        "<div>    <span>value</span>\r\n</div>\r\n",
        serializeSax(
            formatted().build(),
            serializer -> {
              serializer.startElement("", "div", "div", new AttributesImpl());
              serializer.characters(" \t\n ".toCharArray(), 0, 4);
              serializer.startElement("", "span", "span", new AttributesImpl());
              serializer.characters("value".toCharArray(), 0, 5);
              serializer.endElement("", "span", "span");
              serializer.endElement("", "div", "div");
            }));
  }

  @Test
  public void emptyDomTextNodesFollowWhitespaceAndEmptyTagRules() throws Exception {
    Element br = document.createElement("br");
    br.appendChild(document.createTextNode(""));
    fragment.appendChild(br);
    assertEquals("<br>", serialize(0, 72));
    assertEquals("<br/>\r\n", serialize(2, 72));
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, formatted().preserveSpace(true).build(), policy)
        .serialize(fragment);
    assertEquals("<br>\r\n", output.toString());
  }

  @Test
  public void emptySaxCharacterCallbacksCompleteStartTags() throws Exception {
    for (int indent : new int[] {0, 2}) {
      assertEquals(
          "<br>" + (indent == 0 ? "" : "\r\n"),
          serializeSax(
              formatted().indent(indent).build(),
              serializer -> {
                serializer.startElement("", "br", "br", new AttributesImpl());
                // A zero-length slice must not accidentally print the padding character.
                serializer.characters(new char[] {'x'}, 1, 0);
                serializer.endElement("", "br", "br");
              }));
    }
  }

  @Test
  public void ignorableWhitespaceCompletesStartTagsEvenInCompactOutput() throws Exception {
    for (int indent : new int[] {0, 2}) {
      for (String whitespace : new String[] {"", " \t\n"}) {
        char[] padded = ("xx" + whitespace + "yy").toCharArray();
        String expectedWhitespace = indent == 0 ? "" : whitespace;
        assertEquals(
            "<br>" + expectedWhitespace + (indent == 0 ? "" : "\r\n"),
            serializeSax(
                formatted().indent(indent).build(),
                serializer -> {
                  serializer.startElement("", "br", "br", new AttributesImpl());
                  serializer.ignorableWhitespace(padded, 2, whitespace.length());
                  serializer.endElement("", "br", "br");
                }));
      }
    }
  }

  @Test
  public void slicedAndChunkedSaxTextKeepsTheSameWrapping() throws Exception {
    String text = "one two three four five";
    for (int chunkSize : new int[] {1, 2, 7, text.length()}) {
      assertEquals(
          "<div>one two\r\n  three four five</div>\r\n",
          serializeSax(
              formatted().lineWidth(12).build(),
              serializer -> {
                serializer.startElement("", "div", "div", new AttributesImpl());
                char[] padded = ("xx" + text + "yy").toCharArray();
                for (int offset = 0; offset < text.length(); offset += chunkSize) {
                  serializer.characters(
                      padded, offset + 2, Math.min(chunkSize, text.length() - offset));
                }
                serializer.endElement("", "div", "div");
              }));
    }
  }

  @Test
  public void bufferedFormattingStateIsResetBetweenDomSerializations() throws Exception {
    nestedDivs();
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer =
        new ASHTMLSerializer(output, formatted().lineWidth(12).build(), policy);
    serializer.serialize(fragment);
    output.getBuffer().setLength(0);
    DocumentFragment next = document.createDocumentFragment();
    Element span = document.createElement("span");
    span.appendChild(document.createTextNode("value"));
    next.appendChild(span);
    serializer.serialize(next);
    assertEquals("<span>value</span>\r\n", output.toString());
  }

  @Test
  public void longAttributeValuesAreNotSplitAtTheirInternalSpaces() throws Exception {
    Element div = document.createElement("div");
    div.setAttribute("a", "one two three four five");
    div.setAttribute("b", "value");
    fragment.appendChild(div);
    String expected = "<div\r\n  a=\"one two three four five\" b=\"value\"></div>\r\n";
    assertEquals(expected, serialize(2, 12));
    assertEquals(
        expected,
        serializeSax(
            formatted().lineWidth(12).build(),
            serializer -> {
              AttributesImpl attributes = new AttributesImpl();
              attributes.addAttribute("", "a", "a", "CDATA", "one two three four five");
              attributes.addAttribute("", "b", "b", "CDATA", "value");
              serializer.startElement("", "div", "div", attributes);
              serializer.endElement("", "div", "div");
            }));
  }

  @Test
  public void attributesWrapOnlyWhenTheirCombinedWidthExceedsTheLimit() throws Exception {
    Element div = document.createElement("div");
    div.setAttribute("a", "one");
    div.setAttribute("b", "two");
    div.setAttribute("c", "three");
    fragment.appendChild(div);
    String expected = "<div a=\"one\"\r\n  b=\"two\" c=\"three\"></div>\r\n";
    assertEquals(expected, serialize(2, 12));
    assertEquals(
        expected,
        serializeSax(
            formatted().lineWidth(12).build(),
            serializer -> {
              AttributesImpl attributes = new AttributesImpl();
              attributes.addAttribute("", "a", "a", "CDATA", "one");
              attributes.addAttribute("", "b", "b", "CDATA", "two");
              attributes.addAttribute("", "c", "c", "CDATA", "three");
              serializer.startElement("", "div", "div", attributes);
              serializer.endElement("", "div", "div");
            }));
  }

  private HtmlOutputFormat.Builder formatted() {
    return HtmlOutputFormat.builder().omitDocumentType(true).indent(2).lineSeparator("\r\n");
  }

  private String serializeSax(HtmlOutputFormat format, SaxEvents events) throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format, policy);
    serializer.startDocument();
    events.write(serializer);
    serializer.endDocument();
    return output.toString();
  }

  private interface SaxEvents {
    void write(ASHTMLSerializer serializer) throws Exception;
  }

  private void nestedDivs() {
    Element parent = document.createElement("div");
    fragment.appendChild(parent);
    for (int i = 1; i < 4; i++) {
      Element child = document.createElement("div");
      parent.appendChild(child);
      parent = child;
    }
    parent.appendChild(document.createTextNode("value"));
  }

  private String serialize(int indent, int width) throws Exception {
    HtmlOutputFormat format =
        HtmlOutputFormat.builder()
            .omitDocumentType(true)
            .indent(indent)
            .lineWidth(width)
            .lineSeparator("\r\n")
            .build();
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format, policy).serialize(fragment);
    return output.toString();
  }
}

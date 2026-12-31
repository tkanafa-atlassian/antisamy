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

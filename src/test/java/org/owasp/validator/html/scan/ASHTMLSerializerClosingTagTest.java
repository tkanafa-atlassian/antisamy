package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.Locale;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.owasp.validator.html.InternalPolicy;
import org.owasp.validator.html.Policy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.xml.sax.helpers.AttributesImpl;

/** Closing-tag snapshots from the old serializer, including its DOM/SAX and casing differences. */
@RunWith(Parameterized.class)
public class ASHTMLSerializerClosingTagTest {
  private final String tag;
  private final boolean allowEmpty;
  private final boolean requireClosing;
  private final String expectedEmptyDom;
  private final String expectedEmptySax;
  private final String expectedWithText;
  private InternalPolicy policy;

  public ASHTMLSerializerClosingTagTest(
      String tag,
      boolean allowEmpty,
      boolean requireClosing,
      String expectedEmptyDom,
      String expectedEmptySax,
      String expectedWithText) {
    this.tag = tag;
    this.allowEmpty = allowEmpty;
    this.requireClosing = requireClosing;
    this.expectedEmptyDom = expectedEmptyDom;
    this.expectedEmptySax = expectedEmptySax;
    this.expectedWithText = expectedWithText;
  }

  @Parameterized.Parameters(name = "{0}, allowEmpty={1}, requireClosing={2}")
  public static Collection<Object[]> cases() {
    // Explicit snapshots keep the expected output independent of the serializer's tag sets.
    return Arrays.asList(
        new Object[][] {
          {"br", true, false, "<br/>", "<br/>", "<br>value"},
          {"BR", true, false, "<BR/>", "<BR/>", "<BR>value"},
          {"br", true, true, "<br></br>", "<br></br>", "<br>value"},
          {"br", false, false, "<br>", "<br>", "<br>value"},
          {"frame", true, false, "<frame/>", "<frame/>", "<frame>value</frame>"},
          // The old DOM empty-element shortcut differs from ordinary SAX closing for frame.
          {"frame", false, false, "<frame>", "<frame></frame>", "<frame>value</frame>"},
          {"frame", true, true, "<frame></frame>", "<frame></frame>", "<frame>value</frame>"},
          {"embed", true, false, "<embed/>", "<embed/>", "<embed>value</embed>"},
          // The old additional self-closing names were literal, case-sensitive checks.
          {"EMBED", true, false, "<EMBED></EMBED>", "<EMBED></EMBED>", "<EMBED>value</EMBED>"},
          {"Embed", true, false, "<Embed></Embed>", "<Embed></Embed>", "<Embed>value</Embed>"},
          {"source", true, false, "<source/>", "<source/>", "<source>value</source>"},
          {
            "SOURCE",
            true,
            false,
            "<SOURCE></SOURCE>",
            "<SOURCE></SOURCE>",
            "<SOURCE>value</SOURCE>"
          },
          {"track", true, false, "<track/>", "<track/>", "<track>value</track>"},
          {"TRACK", true, false, "<TRACK></TRACK>", "<TRACK></TRACK>", "<TRACK>value</TRACK>"},
          {"wbr", true, false, "<wbr/>", "<wbr/>", "<wbr>value</wbr>"},
          {"WBR", true, false, "<WBR></WBR>", "<WBR></WBR>", "<WBR>value</WBR>"},
          {"embed", true, true, "<embed></embed>", "<embed></embed>", "<embed>value</embed>"},
          {
            "source",
            false,
            false,
            "<source></source>",
            "<source></source>",
            "<source>value</source>"
          },
          {"div", true, false, "<div></div>", "<div></div>", "<div>value</div>"},
          {"div", false, false, "<div></div>", "<div></div>", "<div>value</div>"},
          {"a", true, false, "<a></a>", "<a></a>", "<a>value</a>"},
          {"td", true, false, "<td></td>", "<td></td>", "<td>value</td>"}
        });
  }

  @Before
  public void setUp() throws Exception {
    String literal = "<literal value=\"" + tag.toLowerCase(Locale.ENGLISH) + "\"/>";
    String xml =
        "<anti-samy-rules><directives/><common-regexps/><common-attributes/>"
            + "<global-tag-attributes/><tag-rules/><css-rules/>"
            + "<allowed-empty-tags><literal-list>"
            + (allowEmpty ? literal : "")
            + "</literal-list></allowed-empty-tags><require-closing-tags><literal-list>"
            + (requireClosing ? literal : "")
            + "</literal-list></require-closing-tags></anti-samy-rules>";
    policy =
        (InternalPolicy)
            Policy.getInstance(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  public void emptyDomElementsRetainLegacyClosingSyntax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(expectedEmptyDom + newline(indent), dom(null, indent));
    }
  }

  @Test
  public void emptySaxElementsRetainLegacyClosingSyntax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(expectedEmptySax + newline(indent), sax(null, indent));
    }
  }

  @Test
  public void domElementsWithTextRetainLegacyClosingSyntax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(expectedWithText + newline(indent), dom("value", indent));
    }
  }

  @Test
  public void saxElementsWithTextRetainLegacyClosingSyntax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      assertEquals(expectedWithText + newline(indent), sax("value", indent));
    }
  }

  private String dom(String text, boolean indent) throws Exception {
    Document document = new DocumentImpl();
    DocumentFragment fragment = document.createDocumentFragment();
    Element element = document.createElement(tag);
    if (text != null) {
      element.appendChild(document.createTextNode(text));
    }
    fragment.appendChild(element);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(indent), policy).serialize(fragment);
    return output.toString();
  }

  private String sax(String text, boolean indent) throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(indent), policy);
    serializer.startDocument();
    serializer.startElement("", tag, tag, new AttributesImpl());
    if (text != null) {
      serializer.characters(text.toCharArray(), 0, text.length());
    }
    serializer.endElement("", tag, tag);
    serializer.endDocument();
    return output.toString();
  }

  private HtmlOutputFormat format(boolean indent) {
    return HtmlOutputFormat.builder().omitDocumentType(true).indent(indent ? 2 : 0).build();
  }

  private String newline(boolean indent) {
    return indent ? "\n" : "";
  }
}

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

/** Attribute-value corner cases verified against the Xerces-based serializer. */
public class ASHTMLSerializerAttributeTest {
  private TestPolicy policy;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
  }

  @Test
  public void nullSaxValuesFollowTheEmptyAttributeOption() throws Exception {
    assertEquals("<input title/>", sax("input", "title", null, false, ""));
    assertEquals("<input title=\"\"/>", sax("input", "title", null, true, ""));
  }

  @Test
  public void emptyOrdinaryAttributesFollowTheOptionForBothDomAndSax() throws Exception {
    assertBoth("<input title/>", "input", "title", "", false);
    assertBoth("<input title=\"\"/>", "input", "title", "", true);
  }

  @Test
  public void booleanAttributesAreMinimizedRegardlessOfTheirValueOrEmptyAttributeOption()
      throws Exception {
    for (boolean preserve : new boolean[] {false, true}) {
      for (String value : new String[] {"", "false", "checked", " "}) {
        assertBoth("<input checked/>", "input", "CHECKED", value, preserve);
      }
      assertEquals("<input checked/>", sax("input", "checked", null, preserve, ""));
    }
  }

  @Test
  public void namespacedNullAndEmptyBooleanValuesRemainQuoted() throws Exception {
    for (String uri : new String[] {"urn:example", "http://www.w3.org/1999/xhtml"}) {
      for (boolean preserve : new boolean[] {false, true}) {
        for (String value : new String[] {null, ""}) {
          assertEquals("<input checked=\"\"/>", sax("input", "checked", value, preserve, uri));
        }
      }
    }
  }

  @Test
  public void booleanRecognitionDependsOnBothTheElementAndTheAttributeName() throws Exception {
    assertBoth("<div checked=\"false\"></div>", "div", "checked", "false", true);
    assertBoth("<input data-checked=\"false\"/>", "input", "data-checked", "false", true);
    assertBoth("<input disabled/>", "input", "disabled", "false", true);
  }

  @Test
  public void uriHandlingTakesPrecedenceOverXercesBooleanMetadata() throws Exception {
    // HTMLdtd classified area.href as both a URI and a boolean attribute. URI handling came first.
    assertBoth("<area href=\"false\">", "area", "href", "false", true);
    assertBoth("<area href=\"\">", "area", "href", "", true);
    assertBoth("<area href>", "area", "href", "", false);
  }

  @Test
  public void literalEntitiesAndQuotesAreEscapedWithoutInterpretingTheAttributeValue()
      throws Exception {
    assertBoth(
        "<input title=\"&quot;&lt;&gt;&amp;'&amp;amp;\"/>", "input", "title", "\"<>&'&amp;", true);
  }

  @Test
  public void attributeWhitespaceIsNotNormalizedLikeOrdinaryText() throws Exception {
    assertBoth("<input title=\" \t\n\r &#xc; \"/>", "input", "title", " \t\n\r \f ", true);
  }

  @Test
  public void nonPrintableAttributeCharactersRetainLegacyHexadecimalReferences() throws Exception {
    // Serialization is separate from sanitization; these assertions document the direct API output.
    assertBoth(
        "<input title=\"before&#x0;&#x1;&#x7f;after\"/>",
        "input",
        "title",
        "before\u0000\u0001\u007fafter",
        true);
  }

  private void assertBoth(
      String expected, String tag, String attribute, String value, boolean preserve)
      throws Exception {
    Document document = new DocumentImpl();
    DocumentFragment fragment = document.createDocumentFragment();
    Element element = document.createElement(tag);
    element.setAttribute(attribute, value);
    fragment.appendChild(element);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(preserve), policy).serialize(fragment);
    assertEquals(expected, output.toString());
    assertEquals(expected, sax(tag, attribute, value, preserve, ""));
  }

  private String sax(String tag, String attribute, String value, boolean preserve, String uri)
      throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(preserve), policy);
    AttributesImpl attributes = new AttributesImpl();
    attributes.addAttribute("", attribute, attribute, "CDATA", value);
    serializer.startDocument();
    serializer.startElement(uri, tag, tag, attributes);
    serializer.endElement(uri, tag, tag);
    serializer.endDocument();
    return output.toString();
  }

  private HtmlOutputFormat format(boolean preserve) {
    return HtmlOutputFormat.builder()
        .omitDocumentType(true)
        .preserveEmptyAttributes(preserve)
        .build();
  }
}

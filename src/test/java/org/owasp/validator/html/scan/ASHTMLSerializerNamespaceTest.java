package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.StringReader;
import java.io.StringWriter;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.AttributesImpl;

/** Namespace-aware SAX behavior inherited from Xerces before the serializer migration. */
public class ASHTMLSerializerNamespaceTest {
  private static final String FOREIGN = "urn:example";
  private static final String XHTML = "http://www.w3.org/1999/xhtml";
  private TestPolicy policy;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
  }

  @Test
  public void declaresTheDefaultNamespaceWhenTheQualifiedNameIsOmitted() throws Exception {
    String result =
        serialize(
            serializer -> {
              serializer.startPrefixMapping("", FOREIGN);
              element(serializer, FOREIGN, "item", "", "value");
              serializer.endPrefixMapping("");
            });
    assertEquals("<item xmlns=\"urn:example\">value</item>", result);
    assertEquals(FOREIGN, parsedElement(result).getNamespaceURI());
  }

  @Test
  public void reconstructsPrefixedQualifiedNamesAndEscapesNamespaceUris() throws Exception {
    String uri = "urn:example?a=1&b=2";
    String result =
        serialize(
            serializer -> {
              serializer.startPrefixMapping("X", uri);
              element(serializer, uri, "item", "", "value");
              serializer.endPrefixMapping("X");
            });
    assertEquals("<X:item xmlns:X=\"urn:example?a=1&amp;b=2\">value</X:item>", result);
    assertEquals(uri, parsedElement(result).getNamespaceURI());
  }

  @Test
  public void declaresAllPendingBindings() throws Exception {
    String result =
        serialize(
            serializer -> {
              serializer.startPrefixMapping("one", "urn:one");
              serializer.startPrefixMapping("two", "urn:two");
              element(serializer, "urn:one", "item", "", "value");
            });
    Element root = parsedElement(result);
    assertEquals("urn:one", root.getNamespaceURI());
    assertEquals("urn:one", root.lookupNamespaceURI("one"));
    assertEquals("urn:two", root.lookupNamespaceURI("two"));
    assertTrue(result.contains("xmlns:one=\"urn:one\""));
    assertTrue(result.contains("xmlns:two=\"urn:two\""));
  }

  @Test
  public void retainsExplicitQualifiedNamesWithoutAddingImplicitDeclarations() throws Exception {
    assertEquals(
        "<x:item>value</x:item>",
        serialize(
            serializer -> {
              serializer.startPrefixMapping("x", FOREIGN);
              element(serializer, FOREIGN, "item", "x:item", "value");
            }));
  }

  @Test
  public void restoresAncestorBindingsAfterANestedPrefixRebinding() throws Exception {
    assertEquals(
        "<x:root xmlns:x=\"urn:outer\"><x:item xmlns:x=\"urn:inner\">inner</x:item>"
            + "<x:item xmlns:a=\"urn:attribute\">outer</x:item></x:root>",
        serialize(
            serializer -> {
              serializer.startPrefixMapping("x", "urn:outer");
              serializer.startElement("urn:outer", "root", "", new AttributesImpl());
              serializer.startPrefixMapping("x", "urn:inner");
              element(serializer, "urn:inner", "item", "", "inner");
              serializer.endPrefixMapping("x");
              // This local declaration leaves the element's URI to be resolved from its ancestor.
              serializer.startPrefixMapping("a", "urn:attribute");
              element(serializer, "urn:outer", "item", "", "outer");
              serializer.endPrefixMapping("a");
              serializer.endElement("urn:outer", "root", "");
              serializer.endPrefixMapping("x");
            }));
  }

  @Test
  public void foreignScriptAndStyleTextIsEscaped() throws Exception {
    for (String name : new String[] {"script", "style"}) {
      assertEquals(
          "<" + name + ">a &lt;b&gt; &amp; text</" + name + ">",
          serialize(serializer -> element(serializer, FOREIGN, name, name, "a <b> & text")));
    }
  }

  @Test
  public void htmlAndXhtmlNamespacesKeepTheirRawScriptTextBehavior() throws Exception {
    String text = "if (a < b) x = \"<&\";\n";
    for (String uri : new String[] {"", XHTML}) {
      assertEquals(
          "<script>" + text + "</script>",
          serialize(serializer -> element(serializer, uri, "script", "script", text)));
    }
  }

  @Test
  public void foreignPreElementsDoNotInheritHtmlWhitespaceRules() throws Exception {
    assertEquals(
        "<pre>a  b</pre>",
        serialize(serializer -> element(serializer, FOREIGN, "pre", "pre", "a\n\tb")));
  }

  @Test
  public void namespacedAttributesKeepValuesInsteadOfUsingHtmlMinimization() throws Exception {
    for (String uri : new String[] {FOREIGN, XHTML}) {
      assertEquals(
          "<input checked=\"false\" title=\"\"/>",
          serialize(
              serializer -> {
                AttributesImpl attributes = new AttributesImpl();
                attributes.addAttribute("", "checked", "checked", "CDATA", "false");
                attributes.addAttribute("", "title", "title", "CDATA", "");
                serializer.startElement(uri, "input", "input", attributes);
                serializer.endElement(uri, "input", "input");
              }));
    }
  }

  @Test
  public void omittedQualifiedNamesRetainLegacyExplicitClosingTags() throws Exception {
    assertEquals(
        "<br xmlns=\"urn:example\"></br>",
        serialize(
            serializer -> {
              serializer.startPrefixMapping("", FOREIGN);
              element(serializer, FOREIGN, "br", "", null);
            }));
  }

  @Test
  public void namespaceBindingsAreClearedWhenTheSerializerIsReused() throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(), policy);
    serializer.startDocument();
    serializer.startPrefixMapping("x", FOREIGN);
    element(serializer, FOREIGN, "item", "", "first");
    serializer.endDocument();
    assertEquals("<x:item xmlns:x=\"urn:example\">first</x:item>", output.toString());
    output.getBuffer().setLength(0);
    serializer.startDocument();
    element(serializer, "", "item", "item", "second");
    serializer.endDocument();
    assertEquals("<item>second</item>", output.toString());
  }

  @Test
  public void qualifiedXhtmlScriptNamesStillEscapeTheirText() throws Exception {
    assertEquals(
        "<h:script>a &lt;b&gt; &amp; text</h:script>",
        serialize(serializer -> element(serializer, XHTML, "script", "h:script", "a <b> & text")));
  }

  @Test
  public void omittedNamesCanUseAncestorBindingsWithoutLocalDeclarations() throws Exception {
    // Xerces threw a NullPointerException here. Retain the current serializer's ability to accept
    // valid SAX events while resolving the inherited namespace binding.
    String result =
        serialize(
            serializer -> {
              serializer.startPrefixMapping("x", FOREIGN);
              serializer.startElement(FOREIGN, "root", "", new AttributesImpl());
              element(serializer, FOREIGN, "item", "", "value");
              serializer.endElement(FOREIGN, "root", "");
            });
    assertEquals("<x:root xmlns:x=\"urn:example\"><x:item>value</x:item></x:root>", result);
    assertEquals(FOREIGN, parsedElement(result).getFirstChild().getNamespaceURI());
  }

  @Test
  public void acceptsLocalNamesWithoutNamespaceMappings() throws Exception {
    // No pending mappings must not cause the legacy null-map failure.
    assertEquals(
        "<item>value</item>",
        serialize(serializer -> element(serializer, FOREIGN, "item", "", "value")));
  }

  private String serialize(SaxEvents events) throws Exception {
    StringWriter output = new StringWriter();
    ASHTMLSerializer serializer = new ASHTMLSerializer(output, format(), policy);
    serializer.startDocument();
    events.write(serializer);
    serializer.endDocument();
    return output.toString();
  }

  private HtmlOutputFormat format() {
    return HtmlOutputFormat.builder().omitDocumentType(true).build();
  }

  private void element(
      ASHTMLSerializer serializer, String uri, String local, String qualified, String text)
      throws SAXException {
    serializer.startElement(uri, local, qualified, new AttributesImpl());
    if (text != null) {
      serializer.characters(text.toCharArray(), 0, text.length());
    }
    serializer.endElement(uri, local, qualified);
  }

  private Element parsedElement(String xml) throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setNamespaceAware(true);
    return factory
        .newDocumentBuilder()
        .parse(new InputSource(new StringReader(xml)))
        .getDocumentElement();
  }

  private interface SaxEvents {
    void write(ASHTMLSerializer serializer) throws SAXException;
  }
}

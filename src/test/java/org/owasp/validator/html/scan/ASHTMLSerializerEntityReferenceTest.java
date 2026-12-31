package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import java.io.IOException;
import java.io.StringWriter;
import java.io.Writer;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Before;
import org.junit.Test;
import org.owasp.validator.html.Policy;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.w3c.dom.EntityReference;
import org.xml.sax.SAXException;
import org.xml.sax.helpers.AttributesImpl;

/** Entity-reference preservation previously provided by Xerces' BaseMarkupSerializer. */
public class ASHTMLSerializerEntityReferenceTest {
  private TestPolicy policy;
  private Document document;

  @Before
  public void setUp() throws Exception {
    policy = TestPolicy.getInstance();
    document = new DocumentImpl();
  }

  @Test
  public void domPreservesNamedReferencesRegardlessOfInternationalEntityEncoding() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      for (boolean encode : new boolean[] {false, true}) {
        DocumentFragment fragment = document.createDocumentFragment();
        Element div = document.createElement("div");
        div.appendChild(document.createTextNode("before"));
        for (String name : new String[] {"amp", "nbsp", "custom"}) {
          div.appendChild(document.createEntityReference(name));
        }
        div.appendChild(document.createTextNode("after"));
        fragment.appendChild(div);
        StringWriter output = new StringWriter();
        new ASHTMLSerializer(output, format(indent, true), entityPolicy(encode)).serialize(fragment);
        assertEquals(
            "<div>before&amp;&nbsp;&custom;after</div>" + (indent ? "\n" : ""),
            output.toString());
      }
    }
  }

  @Test
  public void saxPreservesSkippedReferencesWithoutExpandingOrDoubleEscapingThem() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      for (boolean encode : new boolean[] {false, true}) {
        StringWriter output = new StringWriter();
        ASHTMLSerializer serializer =
            new ASHTMLSerializer(output, format(indent, true), entityPolicy(encode));
        serializer.startDocument();
        serializer.startElement("", "div", "div", new AttributesImpl());
        serializer.characters("before".toCharArray(), 0, 6);
        for (String name : new String[] {"amp", "nbsp", "custom"}) {
          serializer.skippedEntity(name);
        }
        serializer.characters("after".toCharArray(), 0, 5);
        serializer.endElement("", "div", "div");
        serializer.endDocument();
        assertEquals(
            "<div>before&amp;&nbsp;&custom;after</div>" + (indent ? "\n" : ""),
            output.toString());
      }
    }
  }

  @Test
  public void referencesCountAsElementContent() throws Exception {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.appendChild(document.createEntityReference("amp"));
    fragment.appendChild(div);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(false, true), policy).serialize(fragment);
    assertEquals("<div>&amp;</div>", output.toString());
  }

  @Test
  public void referenceOnlyInputDoesNotIntroduceADoctypeForDomOrSax() throws Exception {
    for (boolean indent : new boolean[] {false, true}) {
      String expected = "&amp;" + (indent ? "\n" : "");
      DocumentFragment fragment = document.createDocumentFragment();
      fragment.appendChild(document.createEntityReference("amp"));
      StringWriter dom = new StringWriter();
      new ASHTMLSerializer(dom, format(indent, false), policy).serialize(fragment);
      assertEquals(expected, dom.toString());

      StringWriter sax = new StringWriter();
      ASHTMLSerializer serializer = new ASHTMLSerializer(sax, format(indent, false), policy);
      serializer.startDocument();
      serializer.skippedEntity("amp");
      serializer.endDocument();
      assertEquals(expected, sax.toString());
    }
  }

  @Test
  public void domRetainsTheReferenceWhenItHasReplacementChildren() throws Exception {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    EntityReference reference = document.createEntityReference("custom");
    reference.appendChild(document.createTextNode("replacement text"));
    div.appendChild(reference);
    fragment.appendChild(div);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(false, true), policy).serialize(fragment);
    assertEquals("<div>&custom;</div>", output.toString());
  }

  @Test
  public void entityAfterCdataRemainsOutsideTheCdataSection() throws Exception {
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.appendChild(document.createCDATASection("before"));
    div.appendChild(document.createEntityReference("amp"));
    div.appendChild(document.createTextNode("after"));
    fragment.appendChild(div);
    StringWriter output = new StringWriter();
    new ASHTMLSerializer(output, format(false, true), policy).serialize(fragment);
    assertEquals("<div><![CDATA[before]]>&amp;after</div>", output.toString());
  }

  @Test
  public void propagatesDomReferenceWriteFailures() {
    DocumentFragment fragment = document.createDocumentFragment();
    fragment.appendChild(document.createEntityReference("amp"));
    ASHTMLSerializer serializer = new ASHTMLSerializer(failingWriter(), format(false, true), policy);
    IOException failure = assertThrows(IOException.class, () -> serializer.serialize(fragment));
    assertEquals("Reference write failed", failure.getMessage());
  }

  @Test
  public void wrapsSaxReferenceWriteFailures() {
    ASHTMLSerializer serializer = new ASHTMLSerializer(failingWriter(), format(false, true), policy);
    SAXException failure =
        assertThrows(
            SAXException.class,
            () -> {
              serializer.startDocument();
              serializer.skippedEntity("amp");
              serializer.endDocument();
            });
    assertEquals("Reference write failed", failure.getCause().getMessage());
  }

  private TestPolicy entityPolicy(boolean encode) {
    return policy.cloneWithDirective(Policy.ENTITY_ENCODE_INTL_CHARS, Boolean.toString(encode));
  }

  private HtmlOutputFormat format(boolean indent, boolean omitDoctype) {
    return HtmlOutputFormat.builder()
        .omitDocumentType(omitDoctype)
        .preserveEmptyAttributes(true)
        .indent(indent ? 2 : 0)
        .build();
  }

  private Writer failingWriter() {
    return new Writer() {
      @Override
      public void write(char[] chars, int start, int length) throws IOException {
        throw new IOException("Reference write failed");
      }

      @Override
      public void flush() {}

      @Override
      public void close() {}
    };
  }
}

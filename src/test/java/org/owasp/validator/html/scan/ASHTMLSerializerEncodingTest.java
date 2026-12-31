package org.owasp.validator.html.scan;

import static org.junit.Assert.assertEquals;

import java.io.ByteArrayOutputStream;
import java.io.OutputStreamWriter;
import java.io.StringReader;
import java.io.Writer;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.Collection;
import javax.xml.parsers.DocumentBuilderFactory;
import org.htmlunit.cyberneko.xerces.dom.DocumentImpl;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.owasp.validator.html.Policy;
import org.owasp.validator.html.test.TestPolicy;
import org.w3c.dom.Document;
import org.w3c.dom.DocumentFragment;
import org.w3c.dom.Element;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.AttributesImpl;

/** Legacy encoding behavior for ordinary text and attributes, using real byte writers. */
@RunWith(Parameterized.class)
public class ASHTMLSerializerEncodingTest {
  private static final String TEXT = "é € 中 <&";
  private final Charset charset;
  private final boolean encodeEntities;
  private final String expectedValue;

  public ASHTMLSerializerEncodingTest(
      String encoding, boolean encodeEntities, String expectedValue) {
    charset = Charset.forName(encoding);
    this.encodeEntities = encodeEntities;
    this.expectedValue = expectedValue;
  }

  @Parameterized.Parameters(name = "{0}, entities={1}")
  public static Collection<Object[]> encodings() {
    Collection<Object[]> result = new ArrayList<>();
    // These are snapshots of the old serializer, independent of the current entity lookup.
    result.add(new Object[] {"UTF-8", false, "é € 中 &lt;&amp;"});
    result.add(new Object[] {"UTF-8", true, "&eacute; &euro; 中 &lt;&amp;"});
    result.add(new Object[] {"UTF-16LE", false, "é € 中 &lt;&amp;"});
    result.add(new Object[] {"UTF-16LE", true, "&eacute; &euro; 中 &lt;&amp;"});
    result.add(new Object[] {"US-ASCII", false, "&#xe9; &#x20ac; &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"US-ASCII", true, "&eacute; &euro; &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"ISO-8859-1", false, "é &#x20ac; &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"ISO-8859-1", true, "&eacute; &euro; &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"windows-1252", false, "é € &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"windows-1252", true, "&eacute; &euro; &#x4e2d; &lt;&amp;"});
    result.add(new Object[] {"Shift_JIS", false, "&#xe9; &#x20ac; 中 &lt;&amp;"});
    result.add(new Object[] {"Shift_JIS", true, "&eacute; &euro; 中 &lt;&amp;"});
    return result;
  }

  @Test
  public void domTextAndAttributesRetainCharactersAcrossByteEncoding() throws Exception {
    Document document = new DocumentImpl();
    DocumentFragment fragment = document.createDocumentFragment();
    Element div = document.createElement("div");
    div.setAttribute("title", TEXT);
    div.appendChild(document.createTextNode(TEXT));
    fragment.appendChild(div);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (Writer writer = new OutputStreamWriter(bytes, charset)) {
      serializer(writer).serialize(fragment);
    }
    assertOutput(bytes);
  }

  @Test
  public void saxTextAndAttributesRetainCharactersAcrossByteEncoding() throws Exception {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (Writer writer = new OutputStreamWriter(bytes, charset)) {
      ASHTMLSerializer serializer = serializer(writer);
      AttributesImpl attributes = new AttributesImpl();
      attributes.addAttribute("", "title", "title", "CDATA", TEXT);
      serializer.startDocument();
      serializer.startElement("", "div", "div", attributes);
      serializer.characters(TEXT.toCharArray(), 0, TEXT.length());
      serializer.endElement("", "div", "div");
      serializer.endDocument();
    }
    assertOutput(bytes);
  }

  private ASHTMLSerializer serializer(Writer writer) throws Exception {
    TestPolicy policy =
        TestPolicy.getInstance()
            .cloneWithDirective(Policy.ENTITY_ENCODE_INTL_CHARS, Boolean.toString(encodeEntities));
    HtmlOutputFormat format =
        HtmlOutputFormat.builder().encoding(charset).omitDocumentType(true).build();
    return new ASHTMLSerializer(writer, format, policy);
  }

  private void assertOutput(ByteArrayOutputStream bytes) throws Exception {
    String result = new String(bytes.toByteArray(), charset);
    assertEquals("<div title=\"" + expectedValue + "\">" + expectedValue + "</div>", result);
    if (!encodeEntities) {
      // Numeric references must restore the original value after writing to a restrictive charset.
      Element parsed =
          DocumentBuilderFactory.newInstance()
              .newDocumentBuilder()
              .parse(new InputSource(new StringReader(result)))
              .getDocumentElement();
      assertEquals(TEXT, parsed.getAttribute("title"));
      assertEquals(TEXT, parsed.getTextContent());
    }
  }
}

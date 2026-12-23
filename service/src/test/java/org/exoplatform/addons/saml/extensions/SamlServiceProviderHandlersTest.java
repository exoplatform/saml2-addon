package org.exoplatform.addons.saml.extensions;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import javax.xml.parsers.DocumentBuilderFactory;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Pins the handlers of the service provider configuration that the add-on
 * ships (the packaging module), and their order in the file. The signature
 * validation handlers run first whatever that order; the other handlers run in
 * the order of the file.
 */
public class SamlServiceProviderHandlersTest {

  /**
   * The configuration of the service provider, in the packaging module (the
   * tests run in the directory of the service module)
   */
  private static final Path SERVICE_PROVIDER_CONFIGURATION = Path.of("..",
                                                                     "packaging",
                                                                     "src",
                                                                     "main",
                                                                     "resources",
                                                                     "exo-saml2-config",
                                                                     "gatein",
                                                                     "conf",
                                                                     "saml2",
                                                                     "picketlink-sp.xml");

  private static List<String> handlerClasses() throws Exception {
    assertTrue(Files.exists(SERVICE_PROVIDER_CONFIGURATION), SERVICE_PROVIDER_CONFIGURATION.toAbsolutePath().toString());
    try (InputStream in = Files.newInputStream(SERVICE_PROVIDER_CONFIGURATION)) {
      Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
      NodeList handlers = doc.getElementsByTagName("Handler");
      List<String> classes = new ArrayList<>();
      for (int i = 0; i < handlers.getLength(); i++) {
        classes.add(((Element) handlers.item(i)).getAttribute("class"));
      }
      return classes;
    }
  }

  @Test
  public void theSignatureValidationHandlerComesFirst() throws Exception {
    assertEquals("org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureValidationHandler",
                 handlerClasses().get(0));
  }

  @Test
  public void theOtherHandlersKeepTheirOrderAfterIt() throws Exception {
    assertEquals(List.of("org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureValidationHandler",
                         "org.gatein.sso.agent.saml.PortalSAML2LogOutHandler",
                         SAML2ExtendedAuthenticationHandler.class.getName(),
                         "org.picketlink.identity.federation.web.handlers.saml2.RolesGenerationHandler",
                         "org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureGenerationHandler"),
                 handlerClasses());
  }

}

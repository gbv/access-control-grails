package com.k_int.accesscontrol.grails

import com.k_int.accesscontrol.main.PolicyEngine
import com.k_int.folio.FolioClientConfig
import com.k_int.okapi.OkapiClient
import grails.testing.web.controllers.ControllerUnitTest
import grails.gorm.multitenancy.Tenants
import spock.lang.Specification
import spock.util.mop.ConfineMetaClassChanges

import javax.servlet.http.HttpServletRequest
import org.springframework.security.core.userdetails.UserDetails

class TestUser implements UserDetails {
  String id
  String username = 'testuser'
  Collection authorities = []

  @Override Collection getAuthorities() { authorities }
  @Override String getPassword() { null }
  @Override String getUsername() { username }
  @Override boolean isAccountNonExpired() { true }
  @Override boolean isAccountNonLocked() { true }
  @Override boolean isCredentialsNonExpired() { true }
  @Override boolean isEnabled() { true }
}

/**
 * NOTE:
 * This spec statically mocks Tenants.currentId() to avoid requiring
 * a real GORM/multitenancy environment.
 *
 * A better long-term fix would be to extract tenant resolution behind
 * an injectable collaborator (e.g. TenantIdProvider).
 */
@ConfineMetaClassChanges([Tenants])
class PolicyEngineControllerSpec
  extends Specification
  implements ControllerUnitTest<PolicyEngineController> {

  void setup() {
    // Ensure we never touch GORM-backed tenant resolution
    Tenants.metaClass.static.currentId = { -> 'test_schema_access_control_grails' }

    // Minimal config so getPolicyEngine never falls back to OkapiClient
    grailsApplication.config.put('accesscontrol.folio.baseokapiurl', 'http://okapi.example')
    grailsApplication.config.put('accesscontrol.acqunits.enabled', true)
    grailsApplication.config.put('accesscontrol.folio.tenantname', 'test_tenant')
    grailsApplication.config.put('accesscontrol.folio.patronid', 'patron-abc')
  }

  /* ****************** HELPER METHODS ****************** */

  private PolicyEngineController buildController(
    UserDetails patron = null
  ) {
    def p = patron ?: Stub(UserDetails) {
      getUsername() >> 'testuser'
      getAuthorities() >> []
    }

    def controller = new PolicyEngineController(Object) {
      @Override
      protected UserDetails getPatron() {
        p
      }
    }

    controller
  }

  private FolioClientConfig extractFolioConfig(PolicyEngine engine) {
    engine
      .config
      .acquisitionUnitPolicyEngineConfiguration
      .folioClientConfig
  }

  private static void injectOkapiClient(controller, Object client) {
    def field = PolicyEngineController.getDeclaredField('okapiClient')
    field.accessible = true
    field.set(controller, client)
  }

  /* ****************** TESTS ****************** */

  void "convertGrailsHeadersToStringArray returns header name/value pairs"() {
    given:
      HttpServletRequest req = Stub(HttpServletRequest) {
        getHeaderNames() >> Collections.enumeration(['X-OKAPI-URL'] as List)
        getHeaders('X-OKAPI-URL') >> Collections.enumeration(['http://okapi.example'] as List)
      }

    when:
      String[] result = PolicyEngineController.convertGrailsHeadersToStringArray(req)

    then:
      result != null
      result.length == 2
      result[0] == 'X-OKAPI-URL'
      result[1] == 'http://okapi.example'
  }

  void "getPolicyEngine constructs a PolicyEngine instance without touching GORM"() {
    given:
      def controller = buildController()

      // Avoid OkapiClient paths entirely
      controller.okapiClient = null

    when:
      def engine = controller.getPolicyEngine()

    then:
      engine != null
      engine.class.name.contains('PolicyEngine')
  }

  void "patronId resolution precedence edge cases"() {
    given:
      grailsApplication.config.put(
        'accesscontrol.folio.patronid',
        configuredPatronId
      )

      UserDetails patron = patronIdFromUser != null
        ? new TestUser(id: patronIdFromUser)
        : null

      def controller = buildController(patron)

    when:
      def engine = controller.getPolicyEngine()
      def folioConfig = extractFolioConfig(engine)

    then:
      folioConfig.patronId == expected

    where:
      configuredPatronId | patronIdFromUser || expected
      'config-patron'    | 'user-patron'    || 'config-patron'
//    ''                 | 'user-patron'    || 'user-patron' // These currently show that the configuredPatronId CAN BE blank
      null               | 'user-patron'    || 'user-patron'
//    null               | ''               || 'defaultPatronId' // These currently show that the configuredPatronId CAN BE blank
      null               | null             || 'defaultPatronId'
      'config-patron'    | null             || 'config-patron'
  }

  void "acquisition unit engine enablement follows config"() {
    given:
      grailsApplication.config.put(
        'accesscontrol.acqunits.enabled',
        acqUnitsEnabled
      )

      def controller = buildController()

    when:
     def engine = controller.getPolicyEngine()

    then:
      engine.acquisitionUnitPolicyEngine != null == expectedEnabled

    where:
      acqUnitsEnabled || expectedEnabled
      true            || true
      false           || false
      null            || true   // default behaviour
  }

  // IMPORTANT -- The internal-FOLIO logic isn't mockable without pulling in half of Okapi and doing a whole bunch of
  // other stuff, so we cover in int tests instead
  void "folioIsExternal is true when baseOkapiUrl is configured"() {
    given:
      grailsApplication.config.put(
        'accesscontrol.folio.baseokapiurl',
        'http://okapi.example'
      )

      def controller = buildController()

      // Explicitly ensure we never touch internal-FOLIO logic
      controller.okapiClient = null

    when:
      def engine = controller.getPolicyEngine()
      def acqConfig = engine.config.acquisitionUnitPolicyEngineConfiguration

    then:
      acqConfig.externalFolioLogin == true
  }


  void "convertGrailsHeadersToStringArray flattens multiple header values"() {
    given:
      HttpServletRequest req = Stub(HttpServletRequest) {
        getHeaderNames() >> Collections.enumeration(['X-Test'] as List)
        getHeaders('X-Test') >> Collections.enumeration(['a', 'b'] as List)
      }

    when:
      def result = PolicyEngineController.convertGrailsHeadersToStringArray(req)

    then:
      result == ['X-Test', 'a', 'X-Test', 'b']
  }

  void "policy engine configuration is fully populated"() {
    given:
      def controller = buildController()

    when:
      def engine = controller.getPolicyEngine()
      def config = engine.config
      def acqConfig = config.acquisitionUnitPolicyEngineConfiguration

    then:
      config != null
      acqConfig != null
      acqConfig.folioClientConfig != null
      acqConfig.folioClientConfig.baseOkapiUri != null
      acqConfig.folioClientConfig.tenantName != null
  }


}

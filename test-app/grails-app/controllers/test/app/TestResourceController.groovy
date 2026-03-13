package test.app

import com.k_int.accesscontrol.grails.AccessPolicyAwareController
import grails.gorm.multitenancy.CurrentTenant

/**
 * Minimal controller wiring TestResource into AccessPolicyAwareController.
 * Exists only in the test-app — never compiled into the plugin artifact.
 */
@CurrentTenant
class TestResourceController extends AccessPolicyAwareController<TestResource> {

  static responseFormats = ['json']

  TestResourceController() {
    super(TestResource)
  }
}
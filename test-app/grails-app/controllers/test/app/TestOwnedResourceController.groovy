package test.app

import com.k_int.accesscontrol.grails.AccessPolicyAwareController
import grails.gorm.multitenancy.CurrentTenant

/**
 * Controller for the owned resource — exercises the CREATE path where ownerId
 * must be resolved from the POST body rather than from params.id.
 */
@CurrentTenant
class TestOwnedResourceController extends AccessPolicyAwareController<TestOwnedResource> {

  static responseFormats = ['json']

  TestOwnedResourceController() {
    super(TestOwnedResource)
  }
}
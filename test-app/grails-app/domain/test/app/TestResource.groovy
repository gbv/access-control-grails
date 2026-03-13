package test.app

import com.k_int.accesscontrol.core.policycontrolled.PolicyControlled
import grails.gorm.MultiTenant

/**
 * Minimal domain class used by the test-app integration tests to exercise
 * AccessPolicyAwareController without polluting the plugin artifact.
 *
 * Root-level resource (no owner) — standalone policies always apply.
 */
@PolicyControlled(
  resourceTableName   = 'test_resource',
  resourceIdColumn    = 'tr_id',
  resourceIdField     = 'id'
)
class TestResource implements MultiTenant<TestResource> {

  String id
  String name

  static mapping = {
    id    column: 'tr_id', generator: 'uuid2', length: 36
    name  column: 'tr_name'
  }

  static constraints = {
    name nullable: false, blank: false
  }
}
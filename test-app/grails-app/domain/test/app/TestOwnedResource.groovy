package test.app

import com.k_int.accesscontrol.core.PolicyRestriction
import com.k_int.accesscontrol.core.policycontrolled.PolicyControlled
import grails.gorm.MultiTenant

/**
 * Child domain class owned by TestResource.
 * Used to exercise the owned-resource CREATE path — specifically the bug where
 * ownerId was being incorrectly set to resourceId during CREATE.
 *
 * createRestrictionMapping = UPDATE mirrors the real-world pattern used in
 * Entitlement -> SubscriptionAgreement.
 */
@PolicyControlled(
  ownerColumn             = 'tor_owner_fk',
  ownerField              = 'owner',
  ownerClass              = TestResource.class,
  resourceTableName       = 'test_owned_resource',
  resourceIdColumn        = 'tor_id',
  resourceIdField         = 'id',
  createRestrictionMapping  = PolicyRestriction.UPDATE,
  deleteRestrictionMapping  = PolicyRestriction.UPDATE
)
class TestOwnedResource implements MultiTenant<TestOwnedResource> {

  String id
  String name
  TestResource owner

  static belongsTo = [owner: TestResource]

  static mapping = {
    id    column: 'tor_id',       generator: 'uuid2', length: 36
    name  column: 'tor_name'
    owner column: 'tor_owner_fk'
  }

  static constraints = {
    name  nullable: false, blank: false
    owner nullable: false
  }
}
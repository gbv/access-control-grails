package test.app

import grails.testing.mixin.integration.Integration
import spock.lang.Stepwise

/**
 * Integration tests for AccessPolicyAwareController.
 *
 * These tests use a real H2 database and a real Grails app context.
 * No acquisition units are configured, so all canAccess checks return true
 * (no policies = open access). This tests the structural wiring of the
 * controller, not the policy engine logic itself.
 *
 * A separate spec (AccessPolicyAwareControllerWithPoliciesSpec) should test
 * behaviour when policies ARE configured — that requires mocking the FOLIO
 * acquisition unit responses.
 */
@Integration
@Stepwise
class AccessPolicyAwareControllerSpec extends BaseSpec {

  // ---- Tenant setup (inherited from BaseSpec) ----
  // 'Pre-purge tenant' and 'Ensure tenant' run first via Stepwise + BaseSpec

  // ============================================================
  // Root resource (TestResource) — no owner
  // ============================================================

  void 'POST /testResources creates a resource'() {
    when:
    Map resp = doPost('/testResources', [name: 'Resource One'])
    then: 'Created successfully — canUserCreate() returned true with no policies'
    resp.id != null
    resp.name == 'Resource One'
  }

  void 'GET /testResources lists resources'() {
    when:
    List resp = doGet('/testResources')
    then:
    resp.size() == 1
    resp[0].name == 'Resource One'
  }

  void 'GET /testResources/:id shows a single resource'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}")
    then:
    resp.id == id
    resp.name == 'Resource One'
  }

  void 'PUT /testResources/:id updates a resource'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doPut("/testResources/${id}", [name: 'Resource One Updated'])
    then:
    resp.name == 'Resource One Updated'
  }

  // ============================================================
  // canAll / canRead / canCreate / canUpdate / canDelete
  // All should return true with no acquisition units configured
  // ============================================================

  void 'GET /testResources/:id/canAll returns all true'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}/canAll")
    then:
    resp.canRead         == true
    resp.canUpdate       == true
    resp.canCreate       == true
    resp.canDelete       == true
    resp.canApplyPolicies == true
  }

  void 'GET /testResources/:id/canRead returns true'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}/canRead")
    then:
    resp.canRead == true
  }

  void 'GET /testResources/:id/canCreate returns true'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}/canCreate")
    then:
    resp.canCreate == true
  }

  void 'GET /testResources/:id/canUpdate returns true'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}/canUpdate")
    then:
    resp.canUpdate == true
  }

  void 'GET /testResources/:id/canDelete returns true'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    Map resp = doGet("/testResources/${id}/canDelete")
    then:
    resp.canDelete == true
  }

  void 'GET /testResources/:id/policies returns empty list with no policies set'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    List resp = doGet("/testResources/${id}/policies")
    then:
    resp != null
    resp.size() == 0
  }

  // ============================================================
  // DELETE — also exercises AccessPolicyEntity cleanup logic
  // ============================================================

  void 'DELETE /testResources/:id removes the resource'() {
    given:
    String id = doGet('/testResources')[0].id
    when:
    doDelete("/testResources/${id}", null)
    then:
    doGet('/testResources').size() == 0
  }

  // ============================================================
  // Owned resource (TestOwnedResource) — regression for CREATE bug
  //
  // Bug: when creating an owned resource, the controller was setting
  // resourceId = params.id instead of ownerId = body[ownerField]
  // This caused getPolicySql to use the wrong id for the owner-level
  // policy check (UPDATE on the parent), blowing up when the parent
  // id wasn't found.
  // ============================================================

  void 'Setup: create a parent TestResource for owned resource tests'() {
    when:
    Map resp = doPost('/testResources', [name: 'Parent Resource'])
    then:
    resp.id != null
  }

  void 'POST owned resource correctly resolves ownerId from body — regression test'() {
    given: 'We have a parent resource'
    String ownerId = doGet('/testResources')[0].id

    when: 'We POST a new owned resource with the owner id in the body'
    // This is the exact shape that triggered the bug —
    // the controller must read ownerId from body.owner, NOT from params.id
    Map resp = doPost("/testResources/${ownerId}/ownedResources", [
      name : 'Owned Resource One',
      owner: ownerId          // the ownerField declared in @PolicyControlled
    ])

    then: 'Created successfully — ownerId was correctly resolved, not confused with resourceId'
    resp.id != null
    resp.name == 'Owned Resource One'
  }

  void 'GET owned resources lists correctly under parent'() {
    given:
    String ownerId = doGet('/testResources')[0].id
    when:
    List resp = doGet("/testResources/${ownerId}/ownedResources")
    then:
    resp.size() == 1
    resp[0].name == 'Owned Resource One'
  }

  void 'canAll on owned resource returns all true with no policies'() {
    given:
    String ownerId = doGet('/testResources')[0].id
    String ownedId = doGet("/testResources/${ownerId}/ownedResources")[0].id
    when:
    Map resp = doGet("/testResources/${ownerId}/ownedResources/${ownedId}/canAll")
    then:
    resp.canRead         == true
    resp.canUpdate       == true
    resp.canCreate       == true
    resp.canDelete       == true
    resp.canApplyPolicies == true
  }

  void 'POST owned resource with no owner field in body triggers orphaned CREATE path'() {
    given:
    String ownerId = doGet('/testResources')[0].id

    when: 'POST with no owner field — exercises the orphaned CREATE branch in canAccess'
    Map resp = doPost("/testResources/${ownerId}/ownedResources", [
      name: 'Orphaned Resource'
      // deliberately no 'owner' field
    ])

    then: 'Still created — orphaned CREATE falls through to base-level check only'
    resp.id != null
  }

  void 'DELETE owned resource cleans up correctly'() {
    given:
    String ownerId   = doGet('/testResources')[0].id
    List owned       = doGet("/testResources/${ownerId}/ownedResources")
    String ownedId   = owned.find { it.name == 'Owned Resource One' }.id

    when:
    doDelete("/testResources/${ownerId}/ownedResources/${ownedId}", null)

    then:
    doGet("/testResources/${ownerId}/ownedResources")
      .findAll { it.name == 'Owned Resource One' }
      .size() == 0
  }
}
package com.k_int.accesscontrol.grails

import grails.testing.gorm.DomainUnitTest
import spock.lang.Specification
import spock.lang.Unroll

class AccessPolicyEntitySpec extends Specification implements DomainUnitTest<AccessPolicyEntity> {
  @Unroll
  void "test AccessPolicyEntity validation for #field with value [#value]"() {
    given: "an entity with base valid data"
    def entity = new AccessPolicyEntity(
      type: 'ACQ_UNIT',
      policyId: 'policy-123',
      resourceClass: 'com.example.Resource',
      resourceId: 'resource-1'
    )

    when: "we attempt to set the value and validate"
    boolean assignmentFailed = false
    try {
      entity."$field" = value
    } catch (IllegalArgumentException e) {
      assignmentFailed = true
    }

    // Only validate if assignment succeeded
    boolean isValid = !assignmentFailed && entity.validate()

    then: "the result matches expected validity"
    isValid == expectedValid

    and: "if invalid, errors should be present (unless assignment failed)"
    if (!expectedValid && !assignmentFailed) {
      assert entity.errors.hasFieldErrors(field)
    }

    where:
      field           | value        | expectedValid
      // TYPE column checking
      'type'          | 'NONE'       | true
      'type'          | 'ACQ_UNIT'   | true
      'type'          | 'KI_GRANT'   | true
      'type'          | 'DUMMY_TYPE' | false
      // POLICY_ID column checking
      'policyId'      | 'valid-id'   | true
      'policyId'      | ''           | false
      'policyId'      | null         | false
      // RESOURCE_CLASS and RESOURCE_ID column checking
      'resourceClass' | null         | false
      'resourceId'    | null         | false
  }
}
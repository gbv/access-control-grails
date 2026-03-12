package com.k_int.accesscontrol.grails

import com.k_int.accesscontrol.core.PolicyRestriction
import com.k_int.accesscontrol.core.policycontrolled.PolicyControlledManager
import com.k_int.accesscontrol.core.policycontrolled.PolicyControlledMetadata
import com.k_int.accesscontrol.core.policycontrolled.restrictiontree.RTParameterProvider
import com.k_int.accesscontrol.core.sql.AccessControlSql
import com.k_int.accesscontrol.core.sql.AccessControlSqlType
import com.k_int.accesscontrol.core.sql.PolicySubqueryParameters
import com.k_int.accesscontrol.grails.criteria.AccessControlHibernateTypeMapper
import org.hibernate.Session
import org.hibernate.query.NativeQuery
import org.hibernate.type.Type

/**
 * A grails implementation of the {@link RTParameterProvider} from the AccessControl library.
 * This allows a grails controller to construct an object with all the context necessary to then act as a provider
 * within the PolicyEngine for enriching a RestrictionTree.
 */
class GrailsRTParameterProvider implements RTParameterProvider {
  GrailsRTParameterProvider(
    AccessControlHibernateTypeMapper typeMapper,
    PolicyControlledManager policyControlledManager,
    String resourceId,
    String createId,
    String aliasOverride
  ) {
    this.typeMapper = typeMapper
    this.policyControlledManager = policyControlledManager
    this.resourceId = resourceId
    this.createId = createId
    this.aliasOverride = aliasOverride
  }

  GrailsRTParameterProvider(
    AccessControlHibernateTypeMapper typeMapper,
    PolicyControlledManager policyControlledManager,
    String resourceId,
    String createId
  ) {
    this(typeMapper, policyControlledManager, resourceId, createId, null)
  }

  /**
   * The {@link PolicyControlledManager} containing the ownership chain to calculate parameters on for a given ownerLevel
   * @param policyControlledManager
   */
  PolicyControlledManager policyControlledManager

  /**
   * The resource id corresponding to the "start" rung in the ownership chain
   */
  String resourceId

  /**
   * The id to use when CREATE-ing (as there will be no resourceId)
   */
  String createId

  AccessControlHibernateTypeMapper typeMapper

  // TODO It feels a bit like we're gluing stuff in here to avoid doing it "properly", but we can rethink this later
  String aliasOverride // A way to override the resource alias below. Used for fetching AccessPolicyEntity objects from the DB

  String ownerIdProvider(
    int ownerLevel,
    PolicyRestriction restriction
  ) {
    String theId = restriction == PolicyRestriction.CREATE ? createId : resourceId
    int startLevel = restriction == PolicyRestriction.CREATE ? 1 : 0 // For CREATE we are working on the owner NOT on the leaf object itself since it doesn't yet have an id

    // Hmm... for now shortcut out if we hand null in, since we don't actually need to resolve the id for READ LIST for example... not certain about this though
    if (theId == null || ownerLevel < startLevel) { // I'm not sure about the ownerLevel < startLevel part here -- necessary to avoid issues in getOwnerIdSql
      return null
    }

    // First we get the SQL to resolve the owner id
    AccessControlSql sql = policyControlledManager.getOwnerIdSql(theId, ownerLevel, startLevel)

    // Then we build the SQL and perform the query
    AccessPolicyEntity.withSession { Session sess ->
      NativeQuery identifierQuery = sess.createNativeQuery(sql.getSqlString())
      sql.getParameters().eachWithIndex { Object param, int paramIndex  ->
        // Hibernate params start at 1 :(
        identifierQuery.setParameter(paramIndex + 1, param, (Type) typeMapper.getHibernateType((AccessControlSqlType) sql.getTypes()[paramIndex]))
      }
      String id = identifierQuery.list()[0]
      return id
    }
  }

  PolicySubqueryParameters apply(int ownerLevel, PolicyRestriction restriction) {
    String theId = ownerIdProvider(ownerLevel, restriction)

    String resourceAlias = '{alias}'
    if (aliasOverride) {
      resourceAlias = aliasOverride
    } else {
      PolicyControlledMetadata ownerLevelMetadata = policyControlledManager.getOwnerLevelMetadata(ownerLevel)
      if (ownerLevelMetadata.getAliasName()) {
        resourceAlias = ownerLevelMetadata.getAliasName()
      } // This should always be calculated, except for "root" entry which uses the base alias
    }

    String resourceClass = policyControlledManager.resolveOwnerClass(ownerLevel)
    String resourceIdColumn = policyControlledManager.resolveOwnerResourceIdColumn(ownerLevel)

    return PolicySubqueryParameters
      .builder()
      .accessPolicyTableName(AccessPolicyEntity.TABLE_NAME)
      .accessPolicyTypeColumnName(AccessPolicyEntity.TYPE_COLUMN)
      .accessPolicyIdColumnName(AccessPolicyEntity.POLICY_ID_COLUMN)
      .accessPolicyResourceIdColumnName(AccessPolicyEntity.RESOURCE_ID_COLUMN)
      .accessPolicyResourceClassColumnName(AccessPolicyEntity.RESOURCE_CLASS_COLUMN)
      .resourceAlias(resourceAlias) // This alias can be deeply nested from owner or '{alias}' for hibernate top level queries
      .resourceIdColumnName(resourceIdColumn)
      .resourceId(theId) // This might be null (For LIST type queries)
      .resourceClass(resourceClass)
      .build()
  }
}

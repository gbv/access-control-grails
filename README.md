# AccessControl Grails Framework layer

This is the "framework layer" for use with KInt Grails 6 FOLIO modules.
See https://gitlab.com/knowledge-integration/libraries/access-control/access-control for more details

# Releases  (WIP -- steps might not work exactly as advertised)
SNAPSHOT builds are triggered by merges to main branch, and end up in https://nexus.libsdev.k-int.com/repository/maven-snapshots
Releases are triggered by tagging a commit with a version number, and end up in https://nexus.libsdev.k-int.com/repository/releases

SNAPSHOT builds are currently scheduled to run weekly, so there is always a persistent SNAPSHOT version to build from

In order to release a new version, do the following:
- ./gradlew cgTagFinal --withChangelog
- git push --tags
  Eventually it would be nice to be able to merge `main` onto `release` and have it automated.

# Usage
In order to use this library in a FOLIO Grails application, there are a few steps to carry out
See these in action in this [PR in mod-licenses](https://github.com/folio-org/mod-licenses/pull/325).

## Include dependency
Add dependency to `build.gradle`
```gradle
  implementation('com.k_int.accesscontrol:access-control-grails:1.0.0-SNAPSHOT')
```
While working on the library or grails plugin, SNAPSHOT versions are to be included in the module.
Then post QA the releases proper can be done, and versions bumped in FOLIO modules. It is important not to allow
FOLIO module releases to point at the SNAPSHOT versions.

## PolicyControlled on domain objects
For every domain object which is to be controlled by the AccessControl engine, an annotation containing some of the
information about the domain class must be present. This is the step which governs the relationships between parent and
child objects in the engine, so care must be taken to accurately reflect the nature of those.
```groovy
@PolicyControlled(
  resourceIdColumn = "lic_id", // For grails modules we use SQL Column name for resourceId
  resourceIdField = "id",
  resourceTableName = 'license'
)
class License extends LicenseCore implements CustomProperties, MultiTenant<License>, Clonable<License> {
  ...
}
```
and then for child objects
```groovy
@PolicyControlled(
  ownerColumn = 'am_owning_license_fk',
  ownerField = 'owner',
  ownerClass = License.class,
  resourceTableName = 'license', // LicenseAmendment happens to share a table with Licenses
  resourceIdColumn = "lic_id", // For grails modules we use SQL Column name for resourceId
  resourceIdField = "id",
  createRestrictionMapping = PolicyRestriction.UPDATE,
  deleteRestrictionMapping = PolicyRestriction.UPDATE
)
class LicenseAmendment extends LicenseCore implements CustomProperties,MultiTenant<LicenseAmendment>, Clonable<LicenseAmendment>  {
  ...
}
```
See the [AccessControl README](https://gitlab.com/knowledge-integration/libraries/access-control/access-control/-/blob/main/README.md?ref_type=heads) for more information on PolicyControlled.

## Controllers
Controllers for PolicyControlled objects must extend `AccessPolicyAwareController`

```groovy
class LicenseController extends AccessPolicyAwareController<License> {
  ...
}
```

Any preexisting logic must then be hooked up to the controller, for instance using `super.show()`, or manually
reimplementing the access control checks on a fully overridden method.

### UrlMappings
For all of the AccessControl features to be available on the controllers, an entry must be created for them in urlMappings using the utility
```groovy
Closure buildAccessControlRoutes = AccessControlUrlMapping.buildRoutes(
      "/licenses",
      [
        [path: '/licenses', controller: 'license'],
        [path: '/amendments', controller: 'licenseAmendment']
      ]
    )
    buildAccessControlRoutes.delegate = delegate // Ensure we call the helper closure from the UrlMapping context
    buildAccessControlRoutes.call()
```

## Migrations
The AccessControl engine relies on an implementation of `DomainAccessPolicy`. This plugin provides a default grails
implementation, but this must be bootstrapped by way of including a migration file in the `changelog.groovy`
```groovy
databaseChangelong = {
  ...
  include file: 'rbac/access-policy-domain.groovy'
}
```

## Config

### Logging
The logging can be configured in `logback.xml` as follows
```xml
  <!-- Access Control logging -->
  <logger name="com.k_int.folio">
    <level value="INFO" />
  </logger>

  <logger name="com.k_int.accesscontrol">
    <level value="INFO" />
  </logger>
```
In `logback-development.xml` it may be useful instead to set both to `TRACE`

### Application
It is vital for standalone development that the module points at a valid source of policies (Acquisition units)
This can be configured in the `application-dc.yml` (Or whichever application profile is used for grails development)

```yml
accesscontrol:
  folio:
    baseokapiurl: "https://kong-bugfest-sunflower.int.aws.folio.org"
    tenantname: "fs09000000"
    patronid: "9eb67301-6f6e-468f-9b1a-6134dc39a684"
    userlogin: "folio"
    userpassword: "folio"
  acqunits:
    enabled: true
```

The above points at Sunflower bugfest `FOLIO` user.
It is also probably useful to turn off Acquisition units for tests in production `application.yml`
```yml
environments:
  test:
    accesscontrol:
      acqunits:
        enabled: false #Disable acqunits for test by default
```

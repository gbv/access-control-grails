# AccessControl Grails Framework layer

This is the "framework layer" for use with KInt Grails 6 FOLIO modules.
See https://gitlab.com/knowledge-integration/libraries/access-control/access-control for more details

# Releases  (WIP -- steps might not work exactly as advertised)
SNAPSHOT builds are triggered by merges to main branch, and end up in https://nexus.libsdev.k-int.com/repository/maven-snapshots
Releases are triggered by tagging a commit with a version number, and end up in https://nexus.libsdev.k-int.com/repository/releases

In order to release a new version, do the following:
- ./gradlew cgTagFinal --withChangelog
- git push --tags
  Eventually it would be nice to be able to merge `main` onto `release` and have it automated.

package test.app

class UrlMappings {
    static mappings = {

        // Test resource routes (root-level, no owner)
        '/testResources'(resources: 'testResource') {
            collection {
                '/canAll'(controller: 'testResource', action: 'canAll')
            }
            item {
                '/canAll'(controller: 'testResource', action: 'canAll')
                '/canRead'(controller: 'testResource', action: 'canRead')
                '/canCreate'(controller: 'testResource', action: 'canCreate')
                '/canUpdate'(controller: 'testResource', action: 'canUpdate')
                '/canDelete'(controller: 'testResource', action: 'canDelete')
                '/canApplyPolicies'(controller: 'testResource', action: 'canApplyPolicies')
                '/policies'(controller: 'testResource', action: 'policies')
                '/claim'(controller: 'testResource', action: 'claim')
            }
        }

        // Owned resource routes (child of testResource)
        '/testResources/$ownerId/ownedResources'(resources: 'testOwnedResource') {
            item {
                '/canAll'(controller: 'testOwnedResource', action: 'canAll')
                '/canRead'(controller: 'testOwnedResource', action: 'canRead')
                '/canCreate'(controller: 'testOwnedResource', action: 'canCreate')
                '/canUpdate'(controller: 'testOwnedResource', action: 'canUpdate')
                '/canDelete'(controller: 'testOwnedResource', action: 'canDelete')
            }
        }

        // Okapi tenant management (required by grails-okapi)
        '/_/tenant'(controller: 'okapiTenant', action: 'tenant')

        // Default Grails catch-all
        "/$controller/$action?/$id?(.$format)?" {
            constraints {}
        }

        '/'(view: '/index')
        '500'(view: '/error')
        '404'(view: '/notFound')
    }
}
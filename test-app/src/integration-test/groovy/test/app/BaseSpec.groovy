package test.app

import com.k_int.okapi.OkapiHeaders
import com.k_int.web.toolkit.testing.HttpSpec
import io.micronaut.http.exceptions.HttpException
import spock.lang.Ignore
import spock.lang.Shared

/**
 * Base class for test-app integration specs.
 * Mirrors the pattern used in grails-okapi/mod-agreements BaseSpec.
 */
abstract class BaseSpec extends HttpSpec {

  @Shared
  String testTenantId = this.class.simpleName.toLowerCase()

  def setupSpec() {
    httpClientConfig = {
      client.clientCustomizer { HttpURLConnection conn ->
        conn.connectTimeout = 30000
        conn.readTimeout = 30000
      }
    }
    addDefaultHeaders(
      (OkapiHeaders.TENANT): testTenantId,
      (OkapiHeaders.USER_ID): 'test-user-id'
    )
  }

  void 'Pre-purge tenant'() {
    when:
    boolean resp = false
    try {
      doDelete('/_/tenant', null)
      resp = true
    } catch (HttpException ex) {
      resp = true
    }
    then:
    resp == true
  }

  void 'Ensure tenant'() {
    when:
    def resp = doPost('/_/tenant', {
      parameters([['key': 'loadReference', 'value': true]])
    })
    then:
    resp != null
  }
}
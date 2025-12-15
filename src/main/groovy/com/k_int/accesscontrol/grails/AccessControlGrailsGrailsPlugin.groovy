package com.k_int.accesscontrol.grails

import grails.plugins.*

class AccessControlGrailsGrailsPlugin extends Plugin {

  // the version or versions of Grails the plugin is designed for
  def grailsVersion = "6.2.3  > *"

  // TODO Fill in these fields
  def title = "AccessControl grails framework layer" // Headline display name of the plugin
  def author = "Ethan Freestone"
  def authorEmail = "ethan.freestone@k-int.com"
  def description = '''\
    A grails plugin acting as a "framework layer" implementation for the KInt AccessControl engine (RBAC)
  '''
  //def documentation = "https://grails.github.io/AccessControlGrails/"

  // Extra (optional) plugin metadata

  // License: one of 'APACHE', 'GPL2', 'GPL3'
  def license = "APACHE"

  // Details of company behind the plugin (if there is one)
  def organization = [ name: "Knowledge Integration", url: "http://www.k-int.com/" ]

  // Any additional developers beyond the author specified above.
  def developers = [
    [ name: "Ian Ibbotson", email: "ian.ibbotson@k-int.com" ]
  ]

  // See the GrailsOkapi plugin for details on startup etc etc tasks that may need configuring
}
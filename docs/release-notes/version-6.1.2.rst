=============
Version 6.1.2
=============

Features Changed
----------------

* ``mod_wsgi-standalone`` package has been updated to use
  ``mod_wsgi-httpd-2.4.72.1``. This moves from Apache 2.4.69 to Apache
  2.4.72, which includes a range of CVE fixes as detailed in the
  `Apache HTTP Server 2.4.72 changelog <https://dlcdn.apache.org/httpd/CHANGES_2.4.72>`_,
  and from APR-util 1.6.5 to APR-util 1.6.6, which fixes a compilation
  error on older systems. The APR and PCRE2 versions are unchanged at
  1.7.6 and 10.49.

Bugs Fixed
----------

* A daemon process checks that each request it receives was passed to
  it by Apache, using a token derived from a secret that Apache creates
  for each daemon process group when it reads its configuration. The
  secret was generated with the C library ``random()`` function, which
  is not suitable for security purposes, and its value could be
  predicted. Code running on the host as the Apache user could use it
  to forge requests that the daemon process would accept, bypassing
  the checks Apache applies before handing a request over, and run
  Python code with the privileges of the daemon process group's user.
  The secret is now generated from the operating system's source of
  random bytes, using the APR ``apr_generate_random_bytes()`` function.
  Reported by Michael Stevens as GHSA-4v4x-gp4j-299h.

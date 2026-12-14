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

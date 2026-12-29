<!--- Original test sample for the ColdFusion rules. --->
<cfset var1 = "x">

<!-- ruleid: ratflea.coldfusion.query-with-request-value -->
<cfquery name="q" datasource="app">
  SELECT * FROM users WHERE id = #url.id#
</cfquery>

<!-- ok: ratflea.coldfusion.query-with-request-value -->
<cfquery name="q2" datasource="app">
  SELECT * FROM users WHERE id = <cfqueryparam value="#url.id#" cfsqltype="cf_sql_integer">
</cfquery>

<cfscript>
  // ruleid: ratflea.coldfusion.script-query-built-by-concatenation
  r = queryExecute("SELECT * FROM t WHERE a = '" & form.a & "'");
  // ok: ratflea.coldfusion.script-query-built-by-concatenation
  r2 = queryExecute("SELECT * FROM t WHERE a = :a", {a = form.a});
</cfscript>

<cfoutput>
  <!-- ruleid: ratflea.coldfusion.request-value-output-unencoded -->
  <p>Hello #url.name#</p>
  <!-- ok: ratflea.coldfusion.request-value-output-unencoded -->
  <p>Hello #encodeForHTML(url.name)#</p>
</cfoutput>

<!-- ruleid: ratflea.coldfusion.command-from-variable -->
<cfexecute name="#variables.tool#" arguments="-x" timeout="5"></cfexecute>
<!-- ok: ratflea.coldfusion.command-from-variable -->
<cfexecute name="C:\bin\fixed.exe" arguments="-x" timeout="5"></cfexecute>

<!-- ruleid: ratflea.coldfusion.file-path-from-request -->
<cffile action="read" file="#expandPath('./docs/')##url.file#" variable="body">
<!-- ok: ratflea.coldfusion.file-path-from-request -->
<cffile action="read" file="#expandPath('./docs/fixed.txt')#" variable="body2">

<!-- ruleid: ratflea.coldfusion.include-from-variable -->
<cfinclude template="#form.page#.cfm">
<!-- ok: ratflea.coldfusion.include-from-variable -->
<cfinclude template="header.cfm">

<!-- ruleid: ratflea.coldfusion.upload-without-type-check -->
<cffile action="upload" filefield="doc" destination="#expandPath('./up')#" nameconflict="makeunique">
<!-- ok: ratflea.coldfusion.upload-without-type-check -->
<cffile action="upload" filefield="doc" destination="#expandPath('./up')#" accept="image/png,image/jpeg" nameconflict="makeunique">

<!-- ruleid: ratflea.coldfusion.redirect-to-request-value -->
<cflocation url="#url.next#" addtoken="false">
<!-- ok: ratflea.coldfusion.redirect-to-request-value -->
<cflocation url="/home.cfm" addtoken="false">

<cfscript>
  // ruleid: ratflea.coldfusion.dynamic-evaluation
  v = evaluate("form." & name);
  // ruleid: ratflea.coldfusion.weak-hash-or-cipher
  h = hash(pw);
  // ok: ratflea.coldfusion.weak-hash-or-cipher
  h2 = hash(pw, "SHA-256");
</cfscript>

<!-- ruleid: ratflea.coldfusion.cookie-without-protection -->
<cfcookie name="sid" value="#sessionId#">
<!-- ok: ratflea.coldfusion.cookie-without-protection -->
<cfcookie name="sid2" value="#sessionId#" httponly="true" secure="true">

<!-- ruleid: ratflea.coldfusion.credential-in-source -->
<cfquery name="q3" datasource="app" username="svc" password="Sup3rSecret!">SELECT 1</cfquery>
<!-- ok: ratflea.coldfusion.credential-in-source -->
<cfquery name="q4" datasource="app" username="#application.user#" password="#application.pw#">SELECT 1</cfquery>

<!-- ruleid: ratflea.coldfusion.debug-output-left-in -->
<cfdump var="#session#">

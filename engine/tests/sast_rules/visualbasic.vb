' Original test sample for the Visual Basic rules.
Imports System.Data.SqlClient

Public Class Sample
    Sub Demo(userName As String, req As Object)
        ' // ruleid: ratflea.vb.sql-built-by-concatenation
        Dim c1 As New SqlCommand("SELECT * FROM users WHERE name = '" & userName & "'", conn)
        ' // ok: ratflea.vb.sql-built-by-concatenation
        Dim c2 As New SqlCommand("SELECT * FROM users WHERE name = @n", conn)
        ' Dim c3 As New SqlCommand("SELECT * FROM t WHERE a = '" & userName & "'", conn)

        ' // ruleid: ratflea.vb.command-from-text
        Process.Start("cmd.exe", "/c " & userName)
        ' // ok: ratflea.vb.command-from-text
        Process.Start("notepad.exe")

        ' // ruleid: ratflea.vb.unsafe-deserialiser
        Dim f As New BinaryFormatter()

        ' // ruleid: ratflea.vb.xml-external-entities-enabled
        settings.DtdProcessing = DtdProcessing.Parse

        ' // ruleid: ratflea.vb.tls-checks-disabled
        ServicePointManager.ServerCertificateValidationCallback = Function(s, c, ch, e) True

        ' // ruleid: ratflea.vb.weak-hash-or-cipher
        Dim h = New MD5CryptoServiceProvider()

        ' // ruleid: ratflea.vb.credential-in-source
        Dim dbPassword As String = "Sup3rSecret"
        ' // ok: ratflea.vb.credential-in-source
        Dim dbPassword2 As String = GetSecret("db")

        ' // ruleid: ratflea.vb.request-value-to-page-or-redirect
        Response.Write(Request.QueryString("name"))
        ' // ok: ratflea.vb.request-value-to-page-or-redirect
        Response.Write(HttpUtility.HtmlEncode(Request.QueryString("name")))

        ' // ruleid: ratflea.vb.file-path-from-request
        Dim t = File.ReadAllText(Server.MapPath("~/docs/" & Request("file")))

        ' // ruleid: ratflea.vb.cookie-without-protection
        cookie.HttpOnly = False

        ' // ruleid: ratflea.vb.sensitive-value-logged
        Console.WriteLine("login with password " & password)
    End Sub
End Class

Sub Legacy()
' // ruleid: ratflea.vb.error-handling-switched-off
On Error Resume Next
' // ruleid: ratflea.vb.dynamic-code-execution
Execute userCode
' // ruleid: ratflea.vb.script-host-object-created
Set sh = CreateObject("WScript.Shell")
End Sub

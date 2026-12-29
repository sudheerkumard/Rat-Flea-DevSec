using System;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis.CSharp.Scripting;

class Extra
{
    void Re(string input, string pattern)
    {
        // ruleid: ratflea.csharp.regex-without-timeout
        var a = new Regex(pattern);
        // ruleid: ratflea.csharp.regex-without-timeout
        Regex.IsMatch(input, pattern);
        // ok: ratflea.csharp.regex-without-timeout
        var b = new Regex(pattern, RegexOptions.None, TimeSpan.FromSeconds(1));
        // ok: ratflea.csharp.regex-without-timeout
        var c = new Regex(pattern, RegexOptions.NonBacktracking);
    }

    async void Eval(string code)
    {
        // ruleid: ratflea.csharp.runtime-code-evaluation
        await CSharpScript.EvaluateAsync(code);
        // ok: ratflea.csharp.runtime-code-evaluation
        await CSharpScript.EvaluateAsync("1 + 1");
    }

    void Load(string path)
    {
        // ruleid: ratflea.csharp.assembly-loaded-from-variable
        Assembly.LoadFrom(path);
        // ok: ratflea.csharp.assembly-loaded-from-variable
        Assembly.LoadFrom("/opt/app/Plugin.dll");
    }

    void Log(ILogger logger, string user, string password)
    {
        // ruleid: ratflea.csharp.secret-written-to-log
        logger.LogInformation("login {0}", password);
        // ok: ratflea.csharp.secret-written-to-log
        logger.LogInformation("login {0}", user);
    }

    void Up(Microsoft.AspNetCore.Http.IFormFile file, string dir)
    {
        // ruleid: ratflea.csharp.upload-saved-under-client-name
        var p = Path.Combine(dir, file.FileName);
        // ok: ratflea.csharp.upload-saved-under-client-name
        var q = Path.Combine(dir, Guid.NewGuid().ToString());
    }
}

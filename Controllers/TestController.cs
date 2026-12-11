using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Html;
using Microsoft.Data.SqlClient;
using System.Diagnostics;

namespace MvcRuleTests.Controllers;

[ApiController]
[Route("test")]
public class TestController : ControllerBase
{
    // 1. cs/sql-injection (CWE-89): SqlCommand built from a user-controlled string.
    [HttpGet("sql")]
    public IActionResult Sql([FromQuery] string name)
    {
        var query = "SELECT * FROM Users WHERE Name = '" + name + "'";
        using var conn = new SqlConnection("Server=.;Database=app;Trusted_Connection=True;");
        using var cmd = new SqlCommand(query, conn);   // SINK: SqlCommand ctor #0
        return Ok(cmd.CommandText);
    }

    // 2. cs/command-line-injection (CWE-78): user input in ProcessStartInfo.Arguments.
    [HttpGet("cmd")]
    public IActionResult Cmd([FromQuery] string host)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            Arguments = "-c \"ping " + host + "\""        // SINK: ProcessStartInfo.Arguments setter
        };
        Process.Start(psi);
        return Ok();
    }

    // 3. cs/web/xss (CWE-79): user input wrapped as raw HTML.
    [HttpGet("xss")]
    public IActionResult Xss([FromQuery] string q)
    {
        var html = new HtmlString("<div>" + q + "</div>");  // SINK: HtmlString ctor
        return Content(html.Value, "text/html");
    }

    // 4. cs/web/unvalidated-url-redirection (CWE-601): redirect to a user-controlled URL.
    [HttpGet("go")]
    public IActionResult Go([FromQuery] string url)
    {
        return Redirect(url);                               // SINK: ControllerBase.Redirect
    }

    // 5. cs/information-exposure-through-exception (CWE-209): exception detail sent to the client.
    [HttpGet("err")]
    public IActionResult Err()
    {
        try
        {
            throw new InvalidOperationException("internal connection string leaked");
        }
        catch (Exception ex)
        {
            var body = new HtmlString(ex.ToString());       // SINK: HtmlString ctor (b3-ie-remote), SOURCE: exception
            return Content(body.Value, "text/html");
        }
    }
}

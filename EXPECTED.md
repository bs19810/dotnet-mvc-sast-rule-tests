# mvc-rule-tests — minimal ASP.NET Core MVC fixture

Five `[ApiController] : ControllerBase` actions, each a remote-source (`[FromQuery]`) ->
sink flow that must trigger exactly one CodeQL-derived dotnet rule. Built to prove these
rules fire on conventional MVC code (they produce 0 on Blazor `.razor` apps whose input
sources are not modelled).

Target framework: net10.0. One package: Microsoft.Data.SqlClient.

## Expected findings (Controllers/TestController.cs)

| id | rule | CWE | line | sink |
|----|------|-----|------|------|
| T1 | cs/sql-injection | CWE-89 | 18 | `new SqlCommand(query, conn)` ctor arg |
| T2 | cs/command-line-injection | CWE-78 | 29 | `ProcessStartInfo.Arguments` setter |
| T3 | cs/web/xss | CWE-79 | 39 | `new HtmlString("<div>"+q+...)` ctor |
| T4 | cs/web/unvalidated-url-redirection | CWE-601 | 47 | `ControllerBase.Redirect(url)` |
| T5 | cs/information-exposure-through-exception | CWE-209 | 60 | `new HtmlString(ex.ToString())` (source = caught exception) |

Exactly 5 findings; no others. Line numbers are the sink line.

## How to scan

Build it (`dotnet build`), run the SAST tool under test on the repository, and compare its findings with the
table above: exactly these 5 rules at these lines, and nothing else.

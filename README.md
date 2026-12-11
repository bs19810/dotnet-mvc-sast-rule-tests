# dotnet-mvc-sast-rule-tests

Minimal ASP.NET Core MVC (net10.0) fixture for C# SAST taint rules: five controller actions, each a
remote source (`[FromQuery]`) flowing to exactly one sink. Every sample is **intentionally vulnerable** —
do not deploy it.

| rule | CWE |
|---|---|
| cs/sql-injection | CWE-89 |
| cs/command-line-injection | CWE-78 |
| cs/web/xss | CWE-79 |
| cs/web/unvalidated-url-redirection | CWE-601 |
| cs/information-exposure-through-exception | CWE-209 |

Expected findings (file and line per rule) and the scan commands are in [EXPECTED.md](EXPECTED.md).

    dotnet build

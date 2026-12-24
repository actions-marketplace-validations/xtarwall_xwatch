using System.Diagnostics;
using System.Security.Claims;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient();
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization(o =>
{
    o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
});
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
var connStr = builder.Configuration.GetConnectionString("Default");
var allowedHosts = new HashSet<string> { "api.example.com", "cdn.example.com" };

app.MapPost("/admin/role", async (string userId, string role) =>
{
    using var db = new NpgsqlConnection(connStr);
    await db.ExecuteAsync("UPDATE users SET role = @role WHERE id = @userId", new { role, userId });
    return Results.NoContent();
}).RequireAuthorization(p => p.RequireRole("admin"));

app.MapGet("/api/ping", (string host) =>
{
    var psi = new ProcessStartInfo("ping") { RedirectStandardOutput = true };
    psi.ArgumentList.Add("-c");
    psi.ArgumentList.Add("1");
    psi.ArgumentList.Add(host);
    return Process.Start(psi)!.StandardOutput.ReadToEnd();
});

app.MapGet("/api/preview", async (string url, HttpClient http) =>
{
    var uri = new Uri(url);
    if (!allowedHosts.Contains(uri.Host)) return Results.BadRequest();
    return Results.Text(await http.GetStringAsync(uri));
});

app.MapGet("/api/users/{id}", async (int id, ClaimsPrincipal user) =>
{
    using var db = new NpgsqlConnection(connStr);
    var ownerId = user.FindFirstValue(ClaimTypes.NameIdentifier);
    return await db.QuerySingleOrDefaultAsync<User>("SELECT id, email, role FROM users WHERE id = @id AND owner_id = @ownerId", new { id, ownerId });
});

app.Run();

record User(int Id, string Email, string Role);

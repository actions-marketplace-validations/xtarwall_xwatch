using System.Diagnostics;
using Dapper;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddHttpClient();
var app = builder.Build();
var connStr = builder.Configuration.GetConnectionString("Default");

app.MapPost("/admin/role", async (string userId, string role) =>
{
    using var db = new NpgsqlConnection(connStr);
    await db.ExecuteAsync("UPDATE users SET role = @role WHERE id = @userId", new { role, userId });
    return Results.NoContent();
});

app.MapGet("/api/ping", (string host) =>
{
    var p = Process.Start(new ProcessStartInfo("/bin/sh", $"-c 'ping -c 1 {host}'") { RedirectStandardOutput = true });
    return p!.StandardOutput.ReadToEnd();
});

app.MapGet("/api/preview", async (string url, HttpClient http) => await http.GetStringAsync(url));

app.MapGet("/api/users/{id}", async (int id) =>
{
    using var db = new NpgsqlConnection(connStr);
    return await db.QuerySingleOrDefaultAsync<User>("SELECT id, email, role FROM users WHERE id = @id", new { id });
});

app.Run();

record User(int Id, string Email, string Role);

using System.Diagnostics;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace App.Controllers;

[ApiController]
public class AppController : ControllerBase
{
    private readonly string _connStr;
    private readonly HttpClient _httpClient;

    public AppController(IConfiguration config, HttpClient httpClient)
    {
        _connStr = config.GetConnectionString("Default")!;
        _httpClient = httpClient;
    }

    [HttpPost("/admin/role")]
    public async Task<IActionResult> SetRole([FromForm] string userId, [FromForm] string role)
    {
        using var db = new NpgsqlConnection(_connStr);
        await db.ExecuteAsync("UPDATE users SET role = @role WHERE id = @userId", new { role, userId });
        return NoContent();
    }

    [HttpGet("/api/ping")]
    public string Ping([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("/bin/sh", "-c \"ping -c 1 " + host + "\"") { RedirectStandardOutput = true };
        return Process.Start(psi)!.StandardOutput.ReadToEnd();
    }

    [HttpGet("/api/preview")]
    public async Task<string> Preview([FromQuery] string url)
    {
        return await _httpClient.GetStringAsync(url);
    }

    [HttpGet("/api/users/{id}")]
    public async Task<UserRow?> GetUser(int id)
    {
        using var db = new NpgsqlConnection(_connStr);
        return await db.QuerySingleOrDefaultAsync<UserRow>("SELECT id, email, role FROM users WHERE id = @id", new { id });
    }
}

public record UserRow(int Id, string Email, string Role);

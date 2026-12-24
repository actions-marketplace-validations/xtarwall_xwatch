using System.Diagnostics;
using System.Security.Claims;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

namespace App.Controllers;

[ApiController]
[Authorize]
public class AppController : ControllerBase
{
    private static readonly HashSet<string> AllowedHosts = new() { "api.example.com", "cdn.example.com" };
    private readonly string _connStr;
    private readonly HttpClient _httpClient;

    public AppController(IConfiguration config, HttpClient httpClient)
    {
        _connStr = config.GetConnectionString("Default")!;
        _httpClient = httpClient;
    }

    [HttpPost("/admin/role")]
    [Authorize(Roles = "admin")]
    public async Task<IActionResult> SetRole([FromForm] string userId, [FromForm] string role)
    {
        using var db = new NpgsqlConnection(_connStr);
        await db.ExecuteAsync("UPDATE users SET role = @role WHERE id = @userId", new { role, userId });
        return NoContent();
    }

    [HttpGet("/api/ping")]
    public string Ping([FromQuery] string host)
    {
        var psi = new ProcessStartInfo("ping") { RedirectStandardOutput = true };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("1");
        psi.ArgumentList.Add(host);
        return Process.Start(psi)!.StandardOutput.ReadToEnd();
    }

    [HttpGet("/api/preview")]
    public async Task<IActionResult> Preview([FromQuery] string url)
    {
        var uri = new Uri(url);
        if (!AllowedHosts.Contains(uri.Host)) return BadRequest();
        return Content(await _httpClient.GetStringAsync(uri));
    }

    [HttpGet("/api/users/{id}")]
    public async Task<UserRow?> GetUser(int id)
    {
        using var db = new NpgsqlConnection(_connStr);
        var ownerId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return await db.QuerySingleOrDefaultAsync<UserRow>("SELECT id, email, role FROM users WHERE id = @id AND owner_id = @ownerId", new { id, ownerId });
    }
}

public record UserRow(int Id, string Email, string Role);

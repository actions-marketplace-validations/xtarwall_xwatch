using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Web.Models;

namespace Shop.Web.Controllers;

[ApiController]
public class ProfilesController(AppDb db) : ControllerBase
{
    // weak: anyone reads anyone's personal data by id
    [HttpGet("api/profiles/{id:int}")] // @route
    public async Task<Profile?> Get(int id) => await db.Profiles.FindAsync(id);

    // safe twin: the signed-in user's own profile
    [Authorize]
    [HttpGet("api/profiles/me")] // @route
    public async Task<Profile?> Me()
    {
        var uid = User.FindFirstValue(ClaimTypes.NameIdentifier);
        return await db.Profiles.FirstOrDefaultAsync(p => p.UserId == uid);
    }
}

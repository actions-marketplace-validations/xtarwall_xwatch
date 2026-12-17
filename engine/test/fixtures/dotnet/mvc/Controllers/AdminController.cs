using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Web.Models;

namespace Shop.Web.Controllers;

[Authorize(Roles = "Admin")]
[Route("admin/users")]
public class AdminController(AppDb db) : Controller
{
    // safe: admins only
    [HttpDelete("{id}")] // @route
    public async Task<IActionResult> Delete(string id)
    {
        await db.Users.Where(u => u.Id == id).ExecuteDeleteAsync();
        return NoContent();
    }
}

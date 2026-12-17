using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Web.Models;
using Stripe;

namespace Shop.Web.Controllers;

public class OrdersController(AppDb db) : SignedInController
{
    // weak: any signed-in user refunds any order (no owner check), not idempotent
    [HttpPost("{id}/refund")] // @route
    public async Task<IActionResult> Refund(int id)
    {
        var order = await db.Orders.FindAsync(id);
        await new RefundService().CreateAsync(new RefundCreateOptions { Charge = order!.ChargeId });
        return Ok();
    }

    // safe twin: owner-scoped, idempotent
    [HttpPost("{id}/cancel")] // @route
    public async Task<IActionResult> Cancel(int id)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var order = await db.Orders.SingleOrDefaultAsync(o => o.Id == id && o.UserId == userId);
        if (order is null) return NotFound();
        await new RefundService().CreateAsync(new RefundCreateOptions { Charge = order.ChargeId }, new RequestOptions { IdempotencyKey = $"cancel-{order.Id}" });
        return Ok();
    }

    // safe: owner-scoped update of a DTO that [ApiController] validates
    [HttpPut("{id}")] // @route
    public async Task<IActionResult> Update(int id, OrderUpdate dto)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        var order = await db.Orders.SingleAsync(o => o.Id == id && o.UserId == userId);
        order.Note = dto.Note;
        await db.SaveChangesAsync();
        return NoContent();
    }

    [HttpHead("{id}")] // @route  HEAD: no slot in schema v1
    public IActionResult Exists(int id) => Ok();
}

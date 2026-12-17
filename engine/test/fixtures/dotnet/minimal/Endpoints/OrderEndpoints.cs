using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Stripe;

namespace Shop.Api;

public static class OrderEndpoints
{
    public static RouteGroupBuilder MapOrders(this RouteGroupBuilder group)
    {
        // weak: refunds any order by id, no owner check, not idempotent
        group.MapPost("/{orderId}/refund", Refund); // @route
        // safe twin: owner-scoped, idempotent
        group.MapPost("/{orderId}/cancel", Cancel); // @route
        return group;
    }

    static async Task<IResult> Refund(string orderId, AppDb db)
    {
        var order = await db.Orders.FindAsync(orderId);
        await new RefundService().CreateAsync(new RefundCreateOptions { Charge = order!.ChargeId });
        return Results.Ok();
    }

    static async Task<IResult> Cancel(string orderId, ClaimsPrincipal user, AppDb db)
    {
        var uid = user.FindFirstValue(ClaimTypes.NameIdentifier);
        var order = await db.Orders.FirstOrDefaultAsync(o => o.Id == orderId && o.UserId == uid);
        if (order is null) return Results.NotFound();
        await new RefundService().CreateAsync(new RefundCreateOptions { Charge = order.ChargeId }, new RequestOptions { IdempotencyKey = "cancel-" + order.Id });
        return Results.Ok();
    }
}

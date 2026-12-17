using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Shop.Web.Models;
using Stripe;

namespace Shop.Web.Controllers;

[ApiController]
[Authorize]
[Route("api/billing")]
public class BillingController(AppDb db) : ControllerBase
{
    // weak: [AllowAnonymous] beats the class [Authorize]: anyone charges a card, raw body, not idempotent
    [AllowAnonymous]
    [HttpPost("charge")] // @route
    public async Task<IActionResult> Charge([FromBody] JsonElement body)
    {
        await new ChargeService().CreateAsync(new ChargeCreateOptions { Amount = body.GetProperty("amount").GetInt64(), Currency = "usd" });
        return Ok();
    }

    // weak: trusts the webhook payload with no signature check
    [AllowAnonymous]
    [HttpPost("/webhooks/stripe-unsigned")] // @route
    public async Task<IActionResult> Unsigned()
    {
        using var reader = new StreamReader(Request.Body);
        var evt = Stripe.EventUtility.ParseEvent(await reader.ReadToEndAsync());
        db.Payments.Add(new Payment { StripeId = evt.Id });
        await db.SaveChangesAsync();
        return Ok();
    }

    // safe twin: signature checked, duplicate events skipped
    [AllowAnonymous]
    [HttpPost("/webhooks/stripe")] // @route
    public async Task<IActionResult> Signed()
    {
        using var reader = new StreamReader(Request.Body);
        var evt = Stripe.EventUtility.ConstructEvent(await reader.ReadToEndAsync(), Request.Headers["Stripe-Signature"], "whsec_x");
        if (await db.ProcessedEvents.AnyAsync(e => e.Id == evt.Id)) return Ok();
        db.ProcessedEvents.Add(new ProcessedEvent { Id = evt.Id });
        await db.SaveChangesAsync();
        return Ok();
    }
}

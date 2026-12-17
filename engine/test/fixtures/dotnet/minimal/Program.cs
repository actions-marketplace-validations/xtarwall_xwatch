using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using MiniValidation;
using OpenAI.Chat;
using Shop.Api;
using Stripe;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>(o => o.UseNpgsql("Host=db"));
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddAuthorization(o => o.AddPolicy("AdminOnly", p => p.RequireRole("Admin")));
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

var chat = new ChatClient("gpt-4o-mini", "k");
var api = app.MapGroup("/api");

app.MapGet("/health", () => Results.Ok("ok")); // @route  safe: public health check, touches nothing

// weak: charges a card with no sign-in, reads the raw body, not idempotent
api.MapPost("/billing/charge", async (JsonElement body) => // @route
{
    var service = new ChargeService();
    await service.CreateAsync(new ChargeCreateOptions { Amount = body.GetProperty("amount").GetInt64(), Currency = "usd" });
    return Results.Ok();
});

// safe twin: signed in, validated, idempotent
api.MapPost("/billing/topup", async (TopUp req, ClaimsPrincipal user) => // @route
{
    if (!MiniValidator.TryValidate(req, out var errors)) return Results.ValidationProblem(errors);
    var service = new PaymentIntentService();
    await service.CreateAsync(new PaymentIntentCreateOptions { Amount = req.Amount, Currency = "usd" }, new RequestOptions { IdempotencyKey = req.Key });
    return Results.Ok();
}).RequireAuthorization();

var hooks = app.MapGroup("/webhooks").AllowAnonymous();

// weak: trusts the payload with no signature check, not idempotent
hooks.MapPost("/stripe-unsigned", async (HttpRequest request, AppDb db) => // @route
{
    var json = await new StreamReader(request.Body).ReadToEndAsync();
    var evt = Stripe.EventUtility.ParseEvent(json);
    db.Payments.Add(new Payment { StripeId = evt.Id });
    await db.SaveChangesAsync();
    return Results.Ok();
});

// safe twin: signature checked, duplicate events skipped
hooks.MapPost("/stripe", async (HttpRequest request, AppDb db) => // @route
{
    var json = await new StreamReader(request.Body).ReadToEndAsync();
    var evt = Stripe.EventUtility.ConstructEvent(json, request.Headers["Stripe-Signature"], "whsec_x");
    if (await db.ProcessedEvents.AnyAsync(e => e.Id == evt.Id)) return Results.Ok();
    db.ProcessedEvents.Add(new ProcessedEvent { Id = evt.Id });
    await db.SaveChangesAsync();
    return Results.Ok();
});

var customers = api.MapGroup("/customers");
customers.RequireAuthorization();

// weak: any signed-in user reads any customer (no owner check)
customers.MapGet("/{id:int}", async (int id, AppDb db) => await db.Customers.FindAsync(id)); // @route

// safe twin: scoped to the signed-in owner
customers.MapGet("/{id:int}/profile", async (int id, ClaimsPrincipal user, AppDb db) => // @route
{
    var uid = user.FindFirstValue(ClaimTypes.NameIdentifier);
    return await db.Customers.Where(c => c.Id == id && c.OwnerId == uid).FirstOrDefaultAsync();
});

// weak: AI call with no rate limit anywhere in the app
customers.MapPost("/assist", async (Prompt prompt) => // @route
{
    var reply = await chat.CompleteChatAsync(prompt.Text);
    return Results.Ok(reply.Value.Content[0].Text);
});

api.MapGroup("/orders").RequireAuthorization().MapOrders();

var admin = app.MapGroup("/admin");

// weak: deletes users with no sign-in at all
admin.MapDelete("/users/{userId}", async (string userId, AppDb db) => // @route
    await db.Users.Where(u => u.Id == userId).ExecuteDeleteAsync());

// safe twin: admins only (policy requires the Admin role)
admin.MapDelete("/sessions/{sid}", async (string sid, AppDb db) => // @route
    await db.Sessions.Where(s => s.Id == sid).ExecuteDeleteAsync()).RequireAuthorization("AdminOnly");

const string Version = "v1";
app.MapGet($"/{Version}/export", () => Results.Ok()); // @route  the path is built at run time
app.MapMethods("/ping", new[] { "HEAD" }, () => Results.Ok()); // @route  HEAD: no slot in schema v1
app.MapHealthChecks("/healthz"); // @route  served by the framework

// decoys the lexer must never read as routes:
// app.MapGet("/commented-out", () => 1);
/* app.MapPost("/block-commented", () => 1); */
var doc = "app.MapGet(\"/string-fake\", h)";
var verbatim = @"app.MapPost(""/verbatim-fake"", h)";
var raw = """app.MapGet("/raw-fake", h)""";
var interp = $"{(doc.Length > 1 ? "app.MapGet(\"/interp-fake\", h)" : "x")}";

app.Run();

record TopUp([property: System.ComponentModel.DataAnnotations.Required] string Key, long Amount);
record Prompt(string Text);

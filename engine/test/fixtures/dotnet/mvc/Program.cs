using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllersWithViews();
builder.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("ai", w => { w.PermitLimit = 5; w.Window = TimeSpan.FromMinutes(1); }));
builder.Services.AddAuthorization(o => o.AddPolicy("Staff", p => p.RequireRole("Admin")));
var app = builder.Build();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");
app.Run();

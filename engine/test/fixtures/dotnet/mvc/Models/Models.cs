using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

namespace Shop.Web.Models;

public class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Payment> Payments => Set<Payment>();
    public DbSet<ProcessedEvent> ProcessedEvents => Set<ProcessedEvent>();
    public DbSet<Profile> Profiles => Set<Profile>();
    public DbSet<AppUser> Users => Set<AppUser>();
}

public class Order { public int Id { get; set; } public string UserId { get; set; } = ""; public string ChargeId { get; set; } = ""; public string Note { get; set; } = ""; }
public class OrderUpdate { [Required, StringLength(500)] public string Note { get; set; } = ""; }
public class Payment { public int Id { get; set; } public string StripeId { get; set; } = ""; }
public class ProcessedEvent { public string Id { get; set; } = ""; }
public class Profile { public int Id { get; set; } public string UserId { get; set; } = ""; public string Email { get; set; } = ""; }
public class AppUser { public string Id { get; set; } = ""; }
public record AskRequest(string Text);

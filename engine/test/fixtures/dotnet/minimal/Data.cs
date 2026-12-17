using Microsoft.EntityFrameworkCore;

namespace Shop.Api;

public class AppDb(DbContextOptions<AppDb> options) : DbContext(options)
{
    public DbSet<Customer> Customers => Set<Customer>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<Payment> Payments => Set<Payment>();
    public DbSet<ProcessedEvent> ProcessedEvents => Set<ProcessedEvent>();
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<UserSession> Sessions => Set<UserSession>();
}

public class Customer { public int Id { get; set; } public string OwnerId { get; set; } = ""; public string Email { get; set; } = ""; }
public class Order { public string Id { get; set; } = ""; public string UserId { get; set; } = ""; public string ChargeId { get; set; } = ""; }
public class Payment { public int Id { get; set; } public string StripeId { get; set; } = ""; }
public class ProcessedEvent { public string Id { get; set; } = ""; }
public class AppUser { public string Id { get; set; } = ""; }
public class UserSession { public string Id { get; set; } = ""; }

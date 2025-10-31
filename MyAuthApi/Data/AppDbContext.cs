using Microsoft.EntityFrameworkCore;
using MyAuthApi.Models;
namespace MyAuthApi.Data
{
    public class AppDbContext:DbContext
    {
        public AppDbContext(DbContextOptions<AppDbContext> options) : base(options) { }

        public DbSet<User> Users { get; set; } = null!;
        public DbSet<PasswordResetCode> PasswordResetCodes { get; set; } = null!;
    }

}


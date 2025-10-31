using System.ComponentModel.DataAnnotations;
namespace MyAuthApi.Models
{
    public class PasswordResetCode
    {
        [Key]
        public int Id { get; set; }

        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        public string Code { get; set; } = string.Empty;

        public DateTime ExpiresAt { get; set; }

        public bool Used { get; set; } = false;

    }
}

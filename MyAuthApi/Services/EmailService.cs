namespace MyAuthApi.Services
{
    public class EmailService : IEmailService
    {
        private readonly ILogger<EmailService> _logger;
        public EmailService(ILogger<EmailService> logger) => _logger = logger;

        public Task SendPasswordResetCodeAsync(string email, string code)
        {
            // In production: send actual email via SMTP / SendGrid / etc.
            _logger.LogInformation("Password reset code for {Email}: {Code}", email, code);
            return Task.CompletedTask;
        }
    }
}

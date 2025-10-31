namespace MyAuthApi.Services
{
    public interface IEmailService
    {
        Task SendPasswordResetCodeAsync(string email, string code);
    }
   
    
}

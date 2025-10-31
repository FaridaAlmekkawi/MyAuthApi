using MyAuthApi.Models;
namespace MyAuthApi.Services
{
    public interface IJwtService
    {
        string GenerateAccessToken(User user,out DateTime expiresAt);
        string GenerateRefreshToken();
    }
}

using Microsoft.AspNetCore.Mvc; 
using Microsoft.EntityFrameworkCore;
using MyAuthApi.Data;
using MyAuthApi.Models;
using MyAuthApi.DTOs;
using MyAuthApi.Services;
using BCrypt.Net;
namespace MyAuthApi.Controllers
{
    public class AuthController:ControllerBase
    {
        private readonly AppDbContext _db;
        private readonly IJwtService _jwt;
        private readonly IEmailService _email;
        private readonly IConfiguration _config;
        public AuthController(AppDbContext db, IJwtService jwt, IEmailService email, IConfiguration config)
        {
            _db = db;
            _jwt = jwt;
            _email = email;
            _config = config;
        }
        [HttpPost("register")]
        public async Task<IActionResult> Register([FromBody] RegisterRequest req)
        {
            if (await _db.Users.AnyAsync(u => u.Email == req.Email))
                return BadRequest(new { message = "Email already registered" });

            var hashed = BCrypt.Net.BCrypt.HashPassword(req.Password);
            var user = new User
            {
                UserName = req.UserName,
                Email = req.Email,
                PasswordHash = hashed
            };

            _db.Users.Add(user);
            await _db.SaveChangesAsync();

            return Ok(new { message = "Registered successfully" });
        }
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] LoginRequest req)
        {
            var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == req.Email);
            if (user == null || !BCrypt.Net.BCrypt.Verify(req.Password, user.PasswordHash))
                return Unauthorized(new { message = "Invalid credentials" });

            var accessToken = _jwt.GenerateAccessToken(user, out DateTime expiresAt);
            var refreshToken = _jwt.GenerateRefreshToken();

            user.RefreshToken = refreshToken;
            user.RefreshTokenExpiry = DateTime.UtcNow.AddDays(7);
            await _db.SaveChangesAsync();

            var dto = new AuthResponseDto
            {
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                UserName = user.UserName,
                Email = user.Email,
                ExpiresAt = expiresAt
            };

            return Ok(dto);
        }
        [HttpPost("refresh-token")]
        public async Task<IActionResult> RefreshToken([FromBody] RefreshTokenRequest request)
        {
            var refreshToken = request.RefreshToken;

            var user = await _db.Users.FirstOrDefaultAsync(u => u.RefreshToken == refreshToken);
            if (user == null || user.RefreshTokenExpiry == null || user.RefreshTokenExpiry < DateTime.UtcNow)
                return Unauthorized(new { message = "Invalid or expired refresh token" });

            var newAccess = _jwt.GenerateAccessToken(user, out DateTime expiresAt);
            var newRefresh = _jwt.GenerateRefreshToken();

            user.RefreshToken = newRefresh;
            user.RefreshTokenExpiry = DateTime.UtcNow.AddDays(7);
            await _db.SaveChangesAsync();

            return Ok(new { accessToken = newAccess, refreshToken = newRefresh, expiresAt });
        }

        [HttpPost("forgot-password")]
        public async Task<IActionResult> ForgotPassword([FromBody] ForgotRequestDto req)
        {
            var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == req.Email);
            if (user == null) return NotFound(new { message = "Email not found" });

            // generate 6-digit code
            var code = new Random().Next(100000, 999999).ToString();
            var expire = DateTime.UtcNow.AddMinutes(10);

            var entry = new PasswordResetCode
            {
                Email = req.Email,
                Code = code,
                ExpiresAt = expire,
                Used = false
            };

            _db.PasswordResetCodes.Add(entry);
            await _db.SaveChangesAsync();

            await _email.SendPasswordResetCodeAsync(req.Email, code);

            return Ok(new { message = "Verification code sent" });
        }

        [HttpPost("verify-code")]
        public async Task<IActionResult> VerifyCode([FromBody] VerifyCodeDto req)
        {
            var code = await _db.PasswordResetCodes
                .Where(c => c.Email == req.Email && c.Code == req.Code && !c.Used)
                .OrderByDescending(c => c.ExpiresAt)
                .FirstOrDefaultAsync();

            if (code == null || code.ExpiresAt < DateTime.UtcNow)
                return BadRequest(new { message = "Invalid or expired code" });

            // mark used (or keep for later; here we mark used)
            code.Used = true;
            await _db.SaveChangesAsync();

            return Ok(new { message = "Code verified" });
        }

        [HttpPost("reset-password")]
        public async Task<IActionResult> ResetPassword([FromBody] ResetPasswordDto req)
        {
            var code = await _db.PasswordResetCodes
                .Where(c => c.Email == req.Email && c.Code == req.Code && !c.Used)
                .OrderByDescending(c => c.ExpiresAt)
                .FirstOrDefaultAsync();

            if (code == null || code.ExpiresAt < DateTime.UtcNow)
                return BadRequest(new { message = "Invalid or expired code" });

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == req.Email);
            if (user == null) return NotFound(new { message = "User not found" });

            user.PasswordHash = BCrypt.Net.BCrypt.HashPassword(req.NewPassword);

            // optionally mark code used
            code.Used = true;
            await _db.SaveChangesAsync();

            return Ok(new { message = "Password reset successfully" });
        }

        [HttpPost("logout")]
        public async Task<IActionResult> Logout([FromBody] string email)
        {
            var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email);
            if (user == null) return NotFound(new { message = "User not found" });

            user.RefreshToken = null;
            user.RefreshTokenExpiry = null;
            await _db.SaveChangesAsync();

            return Ok(new { message = "Logged out" });
        }

        // Protected example: get current profile
        [HttpGet("profile")]
        // [Authorize] // ensure in Program.cs you set UseAuthentication/Authorization and attributes
        public async Task<IActionResult> Profile()
        {
            // try to read email from claims (JWT)
            var email = User.Claims.FirstOrDefault(c => c.Type == System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Email)?.Value;
            if (email == null) return Unauthorized();

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Email == email);
            if (user == null) return NotFound();

            return Ok(new { user.UserName, user.Email });
        }
    }
}

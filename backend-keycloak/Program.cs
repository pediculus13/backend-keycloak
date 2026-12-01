using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;
var builder = WebApplication.CreateBuilder(args);

// Add services to the container.

builder.Services.AddControllers();
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {       
        options.Authority = builder.Configuration["Keycloak:Authority"];
        options.Audience = builder.Configuration["Keycloak:Audience"];
        options.RequireHttpsMetadata = false; 

        options.MapInboundClaims = false;

        options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            NameClaimType = "preferred_username",
            RoleClaimType = ClaimTypes.Role,
            ValidAudience = builder.Configuration["Keycloak:Audience"],
            ValidateAudience = true,
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Keycloak:Authority"]
        };

        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = ctx =>
            {
                Console.WriteLine("Token Success");
                var identity = (ClaimsIdentity)ctx.Principal!.Identity!;
                var realmAccess = ctx.Principal.FindFirst("realm_access")?.Value;
                if (realmAccess is not null)
                {
                    using var doc = JsonDocument.Parse(realmAccess);
                    if (doc.RootElement.TryGetProperty("roles", out var roles))
                        foreach (var r in roles.EnumerateArray())
                            identity.AddClaim(new Claim(ClaimTypes.Role, r.GetString()!));
                }
                return Task.CompletedTask;
            },
            OnAuthenticationFailed = ctx =>
            {                
                Console.WriteLine($"Auth Failed Error: {ctx.Exception.GetType().FullName}");
                Console.WriteLine($"Auth Failed Message: {ctx.Exception.Message}");
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("AdminOnly", p => p.RequireRole("admin"));

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();


app.MapGet("/api/public", () => new { message = "Endpoint public, without token" });

app.MapGet("/api/me", (ClaimsPrincipal u) => new
{
    sub = u.FindFirstValue("sub"),
    username = u.Identity!.Name,
    email = u.FindFirstValue("email"),
    department = u.FindFirstValue("department"),
    phone = u.FindFirstValue("phone"),
    roles = u.FindAll(ClaimTypes.Role).Select(c => c.Value)
}).RequireAuthorization();

app.MapGet("/api/admin", () => new { message = "Admin-Only Area" })
   .RequireAuthorization("AdminOnly");
app.Run();

using Cw.Server.Auth;
using Cw.Server.Data;
using Cw.Server.Files;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.OpenApi;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("Postgres")
    ?? throw new InvalidOperationException("Укажите строку подключения ConnectionStrings:Postgres.");
var jwtTokens = new JwtTokens(builder.Configuration["Jwt:SigningKey"]);
var storagePath = Path.GetFullPath(
    builder.Configuration["Storage:RootPath"] ?? "storage", builder.Environment.ContentRootPath);

builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(connectionString));
builder.Services.AddSingleton(services =>
    new FileStorage(storagePath, services.GetRequiredService<ILogger<FileStorage>>()));
builder.Services.AddSingleton<DbContext>();
builder.Services.AddSingleton<IPasswordHasher<string>, PasswordHasher<string>>();
builder.Services.AddSingleton(jwtTokens);
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = jwtTokens.CreateValidationParameters();
    });
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.AddSecurityDefinition(JwtBearerDefaults.AuthenticationScheme, new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT"
    });
    options.OperationFilter<BearerSecurityOperationFilter>();
});

var app = builder.Build();

await app.Services.GetRequiredService<DbContext>().InitializeAsync();

app.UseExceptionHandler();
app.UseSwagger();
app.UseSwaggerUI();
app.MapAuthEndpoints();
app.MapFileEndpoints();

await app.RunAsync();

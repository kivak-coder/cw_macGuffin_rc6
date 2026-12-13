using Npgsql;

namespace Cw.Server.Data;

internal sealed class DbContext(NpgsqlDataSource dataSource)
{
    public async Task InitializeAsync()
    {
        await using var command = dataSource.CreateCommand("""
            CREATE TABLE IF NOT EXISTS users (
                login text PRIMARY KEY,
                password_hash text NOT NULL
            )
            """);

        await command.ExecuteNonQueryAsync();
    }

    public async Task<bool> TryAddUserAsync(
        string login, string passwordHash, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand("""
            INSERT INTO users (login, password_hash)
            VALUES ($1, $2)
            ON CONFLICT (login) DO NOTHING
            """);

        command.Parameters.Add(new NpgsqlParameter { Value = login });
        command.Parameters.Add(new NpgsqlParameter { Value = passwordHash });

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public async Task<string?> FindPasswordHashAsync(string login, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "SELECT password_hash FROM users WHERE login = $1");
        command.Parameters.Add(new NpgsqlParameter { Value = login });

        return (string?)await command.ExecuteScalarAsync(cancellationToken);
    }
}

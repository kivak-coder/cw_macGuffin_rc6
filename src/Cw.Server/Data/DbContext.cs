using Cw.Contracts.Responses;
using Npgsql;

namespace Cw.Server.Data;

internal sealed class DbContext(NpgsqlDataSource dataSource)
{
    public async Task InitializeAsync()
    {
        await using var command = dataSource.CreateCommand("""
            CREATE TABLE IF NOT EXISTS users (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                login text NOT NULL UNIQUE,
                password_hash text NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                user_id bigint NOT NULL REFERENCES users (id),
                path text NOT NULL,
                encrypted_data bytea NOT NULL,
                size_bytes bigint GENERATED ALWAYS AS (octet_length(encrypted_data)::bigint) STORED,
                UNIQUE (user_id, path)
            );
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

    public async Task<(long Id, string PasswordHash)?> FindUserAsync(
        string login, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "SELECT id, password_hash FROM users WHERE login = $1");
        command.Parameters.Add(new NpgsqlParameter { Value = login });

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? (reader.GetInt64(0), reader.GetString(1)) : null;
    }

    public async Task<FileInfoDto?> TryAddFileAsync(
        long userId, string path, byte[] encryptedData, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand("""
            INSERT INTO files (user_id, path, encrypted_data)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id, path) DO NOTHING
            RETURNING size_bytes
            """);

        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });
        command.Parameters.Add(new NpgsqlParameter { Value = encryptedData });

        var size = await command.ExecuteScalarAsync(cancellationToken);
        return size is long sizeBytes ? new FileInfoDto(path, sizeBytes) : null;
    }

    public async Task<List<FileInfoDto>> ListFilesAsync(long userId, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand("""
            SELECT path, size_bytes FROM files
            WHERE user_id = $1
            ORDER BY path
            """);
        command.Parameters.Add(new NpgsqlParameter { Value = userId });

        var files = new List<FileInfoDto>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            files.Add(new FileInfoDto(reader.GetString(0), reader.GetInt64(1)));
        }

        return files;
    }

    public async Task<byte[]?> FindFileContentAsync(long userId, string path, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "SELECT encrypted_data FROM files WHERE user_id = $1 AND path = $2");
        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });

        return (byte[]?)await command.ExecuteScalarAsync(cancellationToken);
    }

    public async Task<bool> TryDeleteFileAsync(long userId, string path, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "DELETE FROM files WHERE user_id = $1 AND path = $2");
        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }
}

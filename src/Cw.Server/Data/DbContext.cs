using System.Data;
using Cw.Contracts.Responses;
using Cw.Server.Files;
using Npgsql;

namespace Cw.Server.Data;

internal sealed class DbContext(NpgsqlDataSource dataSource, FileStorage storage)
{
    public async Task InitializeAsync()
    {
        storage.Initialize();
        await using var connection = await dataSource.OpenConnectionAsync();
        await using var transaction = await connection.BeginTransactionAsync();
        await using var command = new NpgsqlCommand("""
            SELECT pg_advisory_xact_lock(194007);

            CREATE TABLE IF NOT EXISTS users (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                login text NOT NULL UNIQUE,
                password_hash text NOT NULL
            );

            CREATE TABLE IF NOT EXISTS files (
                id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                user_id bigint NOT NULL REFERENCES users (id),
                path text NOT NULL,
                size_bytes bigint NOT NULL,
                UNIQUE (user_id, path)
            );
            """, connection, transaction);

        await command.ExecuteNonQueryAsync();
        command.CommandText = "LOCK TABLE files IN ACCESS EXCLUSIVE MODE";
        await command.ExecuteNonQueryAsync();
        await MigrateStoredFilesAsync(connection, transaction);
        await RecoverFileDeletionsAsync(connection, transaction);
        await RelocateFlatFilesAsync(connection, transaction);
        await transaction.CommitAsync();
    }

    private async Task MigrateStoredFilesAsync(NpgsqlConnection connection, NpgsqlTransaction transaction)
    {
        await using var command = new NpgsqlCommand("""
            SELECT EXISTS (
                SELECT 1 FROM pg_attribute
                WHERE attrelid = 'files'::regclass
                    AND attname = 'encrypted_data'
                    AND NOT attisdropped
            )
            """, connection, transaction);

        if (await command.ExecuteScalarAsync() is not true)
        {
            return;
        }

        command.CommandText = "SELECT user_id, id, size_bytes, encrypted_data FROM files ORDER BY id";
        await using (var reader = await command.ExecuteReaderAsync(CommandBehavior.SequentialAccess))
        {
            while (await reader.ReadAsync())
            {
                var userId = reader.GetInt64(0);
                var id = reader.GetInt64(1);
                var sizeBytes = reader.GetInt64(2);
                using var content = reader.GetStream(3);
                await storage.WriteAsync(userId, id, content, sizeBytes, CancellationToken.None, overwrite: true);
            }
        }

        command.CommandText = """
            ALTER TABLE files
                ALTER COLUMN size_bytes DROP EXPRESSION,
                ALTER COLUMN size_bytes SET NOT NULL,
                DROP COLUMN encrypted_data
            """;
        await command.ExecuteNonQueryAsync();
    }

    private async Task RecoverFileDeletionsAsync(NpgsqlConnection connection, NpgsqlTransaction transaction)
    {
        await using var command = new NpgsqlCommand(
            "SELECT user_id FROM files WHERE id = $1", connection, transaction);
        var idParameter = new NpgsqlParameter { NpgsqlDbType = NpgsqlTypes.NpgsqlDbType.Bigint };
        command.Parameters.Add(idParameter);

        foreach (var (userId, id) in storage.GetStagedDeletions())
        {
            idParameter.Value = id;
            if (await command.ExecuteScalarAsync() is long ownerId && (userId is null || userId == ownerId))
            {
                storage.RestoreStagedFile(userId, id);
            }
            else
            {
                storage.CompleteDeletion(userId, id);
            }
        }
    }

    private async Task RelocateFlatFilesAsync(NpgsqlConnection connection, NpgsqlTransaction transaction)
    {
        if (!storage.HasFlatFiles())
        {
            return;
        }

        await using var command = new NpgsqlCommand(
            "SELECT user_id, id FROM files", connection, transaction);
        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            storage.MoveFlatFile(reader.GetInt64(0), reader.GetInt64(1));
        }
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
        long userId, string path, Stream content, long sizeBytes, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var command = new NpgsqlCommand("""
            INSERT INTO files (user_id, path, size_bytes)
            VALUES ($1, $2, $3)
            ON CONFLICT (user_id, path) DO NOTHING
            RETURNING id
            """, connection, transaction);

        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });
        command.Parameters.Add(new NpgsqlParameter { Value = sizeBytes });

        if (await command.ExecuteScalarAsync(cancellationToken) is not long id)
        {
            return null;
        }

        await storage.WriteAsync(userId, id, content, sizeBytes, cancellationToken);
        await transaction.CommitAsync(CancellationToken.None);
        return new FileInfoDto(path, sizeBytes);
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

    public async Task<Stream?> FindFileContentAsync(long userId, string path, CancellationToken cancellationToken)
    {
        await using var command = dataSource.CreateCommand(
            "SELECT id FROM files WHERE user_id = $1 AND path = $2");
        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });

        return await command.ExecuteScalarAsync(cancellationToken) is long id ? storage.TryOpenRead(userId, id) : null;
    }

    public async Task<bool> TryDeleteFileAsync(long userId, string path, CancellationToken cancellationToken)
    {
        await using var connection = await dataSource.OpenConnectionAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);
        await using var command = new NpgsqlCommand(
            "DELETE FROM files WHERE user_id = $1 AND path = $2 RETURNING id", connection, transaction);
        command.Parameters.Add(new NpgsqlParameter { Value = userId });
        command.Parameters.Add(new NpgsqlParameter { Value = path });

        if (await command.ExecuteScalarAsync(cancellationToken) is not long id)
        {
            return false;
        }

        storage.StageDeletion(userId, id);
        await transaction.CommitAsync(CancellationToken.None);
        storage.CompleteDeletion(userId, id);
        return true;
    }
}

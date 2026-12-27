CREATE PROCEDURE dbo.usp_search @term NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    EXEC('SELECT * FROM dbo.items WHERE name = ''' + @term + '''');
    EXEC master..xp_cmdshell 'dir';
END
GO

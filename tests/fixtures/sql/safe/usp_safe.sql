CREATE PROCEDURE dbo.usp_safe @term NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    EXEC sp_executesql N'SELECT * FROM dbo.items WHERE name = @t', N'@t NVARCHAR(100)', @t = @term;
END
GO

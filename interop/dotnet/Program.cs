using ZeroProofly.Interop;

if (args is not [var wallet, var checker])
{
    Console.Error.WriteLine("usage: <wallet program> <folder of the published checker>. See ../run.");
    return 2;
}
return await Trial.RunAsync(Path.GetFullPath(wallet), Path.GetFullPath(checker));

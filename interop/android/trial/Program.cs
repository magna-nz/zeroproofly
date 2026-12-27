using ZeroProofly.Interop.Android;

if (args is not [var adb, var serial, var apk, var authority, var checker, .. var more] || more.Length > 1)
{
    Console.Error.WriteLine("usage: <adb> <phone> <apk> <folder of the test authority> <folder of the published checker> [<folder for pictures>]. See ../run.");
    return 2;
}
return await PhoneTrial.RunAsync(adb, serial, Path.GetFullPath(apk), Path.GetFullPath(authority), Path.GetFullPath(checker), more is [var pictures] ? Path.GetFullPath(pictures) : null);

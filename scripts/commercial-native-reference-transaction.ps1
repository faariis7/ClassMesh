# Disposable fixed-fixture native transaction probe; never a product adapter.
param(
    [Parameter(Mandatory)][ValidateSet('CompileOnly','Abort','Interrupt','ReadAborted','Race','ReadWinner','Stale',
        'SeedCheckpoint','InterruptCheckpoint','AdvanceCheckpoint','ReadInitialCheckpoint','ReadCommittedCheckpoint')][string]$Mode,
    [ValidatePattern('\AClassMesh-commercial-reference-lab-[0-9a-f]{32}\z')][string]$Scope,
    [ValidatePattern('\A[0-9a-f]{64}(?::[0-9a-f]{64})?\z')][string]$Digests
)
$ErrorActionPreference = 'Stop'
$digestCount = if ($Mode -eq 'SeedCheckpoint') { 1 }
    elseif ($Mode -in @('InterruptCheckpoint','AdvanceCheckpoint')) { 2 } else { 0 }
$actualDigestCount = if ($Digests) { ($Digests -split ':').Count } else { 0 }
if ($actualDigestCount -ne $digestCount) { throw 'Wrong ciphertext digest count for lab operation' }
if ($Mode -eq 'CompileOnly') {
    if ($PSBoundParameters.ContainsKey('Scope')) { throw 'CompileOnly takes no scope' }
} else {
    if (-not $Scope) { throw 'Explicit isolated scope required' }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Lab administrator required'
    }
}
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class CommercialReferenceTransactionLab {
    const int Binary = 3, Conflict = 6800, QuerySet64 = 0x103;
    const string Value = "SyntheticReference", Reservation = "WriterReservation";
    enum Result { Committed, Stale, Conflicted, Aborted }

    [DllImport("KtmW32.dll", SetLastError=true)]
    static extern SafeWaitHandle CreateTransaction(IntPtr a, IntPtr uow, uint options,
        uint level, uint flags, uint timeout, IntPtr description);
    [DllImport("KtmW32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool CommitTransaction(SafeWaitHandle tx);
    [DllImport("KtmW32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool RollbackTransaction(SafeWaitHandle tx);
    [DllImport("KtmW32.dll", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetTransactionId(SafeWaitHandle tx, out Guid id);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int RegOpenKeyTransactedW(SafeRegistryHandle key, string subkey,
        uint options, int access, out SafeRegistryHandle opened, SafeWaitHandle tx, IntPtr extended);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int RegQueryValueExW(SafeRegistryHandle key, string name, IntPtr reserved,
        out uint type, [Out] byte[] bytes, ref uint length);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int RegSetValueExW(SafeRegistryHandle key, string name, uint reserved,
        uint type, byte[] bytes, uint length);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    static extern int RegFlushKey(SafeRegistryHandle key);

    static void Check(int status, string stage) {
        if (status != 0) throw new InvalidOperationException(stage + ": Win32 " + status);
    }
    static void CheckBool(bool result, string stage) {
        if (!result) throw new InvalidOperationException(stage + ": Win32 " + Marshal.GetLastWin32Error());
    }
    static byte[] Fixture(byte generation, byte digest) {
        byte[] record = new byte[113];
        Array.Copy(System.Text.Encoding.ASCII.GetBytes("CMREF001"), record, 8);
        record[8] = 1; record[9] = 97; record[80] = generation;
        for (int i = 81; i < record.Length; i++) record[i] = digest;
        return record;
    }
    static byte[] Read(SafeRegistryHandle key) {
        byte[] buffer = new byte[114]; uint size = (uint)buffer.Length; uint kind;
        Check(RegQueryValueExW(key, Value, IntPtr.Zero, out kind, buffer, ref size), "query");
        if (kind != Binary || size != 113) throw new InvalidOperationException("bad lab fixture");
        return buffer.Take(113).ToArray();
    }
    static byte[] ReadFence(SafeRegistryHandle key) {
        byte[] bytes = new byte[17]; uint size = 17, kind;
        int status = RegQueryValueExW(key, Reservation, IntPtr.Zero, out kind, bytes, ref size);
        if (status == 2) return null;
        Check(status, "reservation query");
        if (kind != Binary || size != 16) throw new InvalidOperationException("bad reservation");
        return bytes.Take(16).ToArray();
    }
    static void Write(SafeRegistryHandle key, string name, byte[] bytes) {
        Check(RegSetValueExW(key, name, 0, Binary, bytes, (uint)bytes.Length), "write");
    }
    static RegistryKey Open(RegistryKey root, string scope) {
        if (!Regex.IsMatch(scope, @"\AClassMesh-commercial-reference-lab-[0-9a-f]{32}\z"))
            throw new InvalidOperationException("wrong scope");
        RegistryKey key = root.OpenSubKey("SOFTWARE\\" + scope, true);
        if (key == null) throw new InvalidOperationException("missing lab fixture");
        return key;
    }
    static Result Attempt(string scope, byte digest, bool abort, Action staged) {
        return Attempt(scope, Fixture(1, 90), Fixture(2, digest), abort, staged);
    }
    static Result Attempt(string scope, byte[] old, byte[] next, bool abort, Action staged) {
        using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (RegistryKey key = Open(root, scope)) {
            using (SafeWaitHandle tx = CreateTransaction(IntPtr.Zero, IntPtr.Zero, 0, 0, 0, 10000, IntPtr.Zero)) {
                if (tx == null || tx.IsInvalid) throw new InvalidOperationException("create transaction");
                byte[] fence;
                SafeRegistryHandle reserved;
                int status = RegOpenKeyTransactedW(key.Handle, null, 0, QuerySet64, out reserved, tx, IntPtr.Zero);
                using (reserved) {
                    if (status == Conflict) return Result.Conflicted;
                    Check(status, "transaction open");
                    if (reserved == null || reserved.IsInvalid) throw new InvalidOperationException("invalid handle");
                    Guid id; CheckBool(GetTransactionId(tx, out id), "transaction id");
                    fence = id.ToByteArray();
                    status = RegSetValueExW(reserved, Reservation, 0, Binary, fence, (uint)fence.Length);
                    if (status == Conflict) return Result.Conflicted;
                    Check(status, "reserve");
                    if (!Read(reserved).SequenceEqual(old)) {
                        CheckBool(RollbackTransaction(tx), "rollback stale");
                        return Result.Stale;
                    }
                    Write(reserved, Value, next);
                    if (abort) {
                        CheckBool(RollbackTransaction(tx), "rollback");
                        return Result.Aborted;
                    }
                    if (staged != null) staged();
                    Console.WriteLine("NATIVE_COMMIT_STARTED");
                    Console.Out.Flush();
                    CheckBool(CommitTransaction(tx), "commit");
                }
                // An error after commit is not a success or permission to retry.
                Check(RegFlushKey(key.Handle), "flush");
                if (!Read(key.Handle).SequenceEqual(next) || !fence.SequenceEqual(ReadFence(key.Handle) ?? new byte[0]))
                    throw new InvalidOperationException("post-commit readback mismatch");
                return Result.Committed;
            }
        }
    }
    static string Winner(string scope) {
        using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (RegistryKey key = Open(root, scope)) {
            byte[] actual = Read(key.Handle), fence = ReadFence(key.Handle);
            if (!actual.SequenceEqual(Fixture(2, 65)) || fence == null)
                throw new InvalidOperationException("unknown winner");
            return "WINNER=A\nFENCE=" + BitConverter.ToString(fence).Replace("-", "").ToLowerInvariant();
        }
    }
    static void ReadAborted(string scope) {
        using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
        using (RegistryKey key = Open(root, scope)) {
            if (!Read(key.Handle).SequenceEqual(Fixture(1, 90)) || ReadFence(key.Handle) != null)
                throw new InvalidOperationException("abort changed state");
        }
    }
    static void ExitStaged() {
        Console.WriteLine("INTERRUPTING_WITH_OPEN_TRANSACTION");
        Console.Out.Flush();
        Environment.Exit(97);
    }
    static byte[] Checkpoint(byte generation, string digest) {
        byte[] record = Fixture(generation, 0);
        for (int i = 0; i < 32; i++) record[81 + i] = Convert.ToByte(digest.Substring(i * 2, 2), 16);
        return record;
    }
    public static void RunCheckpoint(string mode, string scope, string digests) {
        if (mode == "ReadInitialCheckpoint" || mode == "ReadCommittedCheckpoint") {
            byte generation = mode == "ReadInitialCheckpoint" ? (byte)1 : (byte)2;
            using (RegistryKey root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (RegistryKey key = Open(root, scope)) {
                byte[] actual = Read(key.Handle), fence = ReadFence(key.Handle);
                if (!actual.Take(81).SequenceEqual(Fixture(generation, 0).Take(81)) || fence == null)
                    throw new InvalidOperationException("unexpected checkpoint reference or reservation");
                Console.WriteLine("CHECKPOINT_DIGEST=" + Hex(actual.Skip(81).ToArray()));
                Console.WriteLine("FENCE=" + Hex(fence));
            }
            return;
        }
        bool seed = mode == "SeedCheckpoint";
        if (!seed && mode != "AdvanceCheckpoint" && mode != "InterruptCheckpoint")
            throw new InvalidOperationException("bad checkpoint mode");
        string[] values = digests.Split(':');
        byte[] before = seed ? Fixture(1, 90) : Checkpoint(1, values[0]);
        byte[] after = seed ? Checkpoint(1, values[0]) : Checkpoint(2, values[1]);
        Action staged = mode == "InterruptCheckpoint" ? (Action)ExitStaged : null;
        if (Attempt(scope, before, after, false, staged) != Result.Committed || staged != null)
            throw new InvalidOperationException("checkpoint commit did not complete as requested");
        Console.WriteLine("CHECKED_CHECKPOINT_COMMIT");
    }
    static string Hex(byte[] bytes) {
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }
    public static void Run(string mode, string scope) {
        if (mode == "Abort") {
            if (Attempt(scope, 65, true, null) != Result.Aborted) throw new InvalidOperationException("abort failed");
            Console.WriteLine("TRANSACTION_ABORTED");
        } else if (mode == "Interrupt") {
            Attempt(scope, 65, false, ExitStaged);
            throw new InvalidOperationException("writer did not exit during the transaction");
        } else if (mode == "ReadAborted") {
            ReadAborted(scope);
            Console.WriteLine("ABORT_REFERENCE_AND_RESERVATION_UNCHANGED");
        } else if (mode == "Race") {
            using (var staged = new ManualResetEventSlim(false))
            using (var checkedConflict = new ManualResetEventSlim(false)) {
                bool conflict = false;
                Task<Result> a = Task.Factory.StartNew(() => Attempt(scope, 65, false, () => {
                    staged.Set();
                    if (!checkedConflict.Wait(6000) || !conflict)
                        throw new InvalidOperationException("no overlapping conflict");
                }));
                Task<Result> b = Task.Factory.StartNew(() => {
                    if (!staged.Wait(6000)) throw new TimeoutException("writer not staged");
                    try {
                        Result result = Attempt(scope, 66, false, null);
                        conflict = result == Result.Conflicted;
                        return result;
                    } finally { checkedConflict.Set(); }
                });
                if (!Task.WaitAll(new Task[] { a, b }, 25000)) throw new TimeoutException("race");
                if (a.Result != Result.Committed || b.Result != Result.Conflicted)
                    throw new InvalidOperationException("unexpected race");
                Console.WriteLine("EXACTLY_ONE_WRITER_COMMITTED");
                Console.WriteLine("OVERLAPPING_RESERVATION_CONFLICT");
                Console.WriteLine("CHECKED_REG_FLUSH_AND_READBACK");
                Console.WriteLine(Winner(scope));
            }
        } else if (mode == "ReadWinner") {
            Console.WriteLine(Winner(scope));
            Console.WriteLine("EXACT_WINNER_REOPEN");
        } else if (mode == "Stale") {
            string prior = Winner(scope);
            if (Attempt(scope, 65, false, null) != Result.Stale || Winner(scope) != prior)
                throw new InvalidOperationException("stale writer mutated fixture");
            Console.WriteLine(prior);
            Console.WriteLine("STALE_WRITER_REJECTED");
        } else throw new InvalidOperationException("bad mode");
    }
}
'@
if ($Mode -eq 'CompileOnly') {
    'COMMERCIAL_TRANSACTION_COMPILE_ONLY_OK'
} elseif ($Mode -like '*Checkpoint') {
    [CommercialReferenceTransactionLab]::RunCheckpoint($Mode, $Scope, $Digests)
} else {
    [CommercialReferenceTransactionLab]::Run($Mode, $Scope)
}

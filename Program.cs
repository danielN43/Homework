using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SimpleVoting;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private static void Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.InputEncoding = Encoding.UTF8;

        string dataDir = Path.Combine(AppContext.BaseDirectory, "data");
        var system = new VotingSystem(dataDir, JsonOpts);
        system.SyncBehindValidNodes();

        while (true)
        {
            Console.WriteLine();
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("==============================================");
            Console.WriteLine("   АНОНИМНО ГЛАСУВАНЕ — ПРОСТ C# ПРОТОТИП");
            Console.WriteLine("==============================================");
            Console.ResetColor();
            Console.WriteLine($"Възли: {system.GetQuickStatusLine()}");
            Console.WriteLine("1. Гласувай (сляп подпис + анонимен запис)");
            Console.WriteLine("2. Проследи своя глас (по Receipt код)");
            Console.WriteLine("3. Резултати и списък на анонимните гласове");
            Console.WriteLine("4. Провери целостта на мрежата (Node1..Node3)");
            Console.WriteLine("5. Демо: Подмени глас в Node2 (симулация на измама)");
            Console.WriteLine($"6. Демо: {(system.IsNode3Online ? "Спри" : "Пусни")} Node3 (кворум 2/3)");
            Console.WriteLine("7. Ново демо (изчисти всички данни)");
            Console.WriteLine("0. Изход");
            Console.Write("\nИзбор: ");

            string choice = Console.ReadLine()?.Trim() ?? "";
            Console.WriteLine();

            switch (choice)
            {
                case "1": system.CastVote(); break;
                case "2": system.TrackVote(); break;
                case "3": system.ShowResults(); break;
                case "4": system.CheckNetwork(offerRepair: true); break;
                case "5": system.TamperDemo(); break;
                case "6": system.ToggleNode3(); break;
                case "7": system.ResetDemo(); break;
                case "0": return;
                default: PrintWarn("Невалиден избор. Въведете цифра от 0 до 7."); break;
            }
        }
    }

    internal static void PrintOk(string msg) => PrintColor(ConsoleColor.Green, msg);
    internal static void PrintErr(string msg) => PrintColor(ConsoleColor.Red, msg);
    internal static void PrintWarn(string msg) => PrintColor(ConsoleColor.Yellow, msg);

    private static void PrintColor(ConsoleColor color, string msg)
    {
        Console.ForegroundColor = color;
        Console.WriteLine(msg);
        Console.ResetColor();
    }
}

internal record Block(
    int Index,
    string PreviousHash,
    string Timestamp,
    string Token,
    string BlindSignature,
    string Choice,
    string ReceiptHash,
    string Hash);

internal record SavedKeys(string EHex, string NHex, string DHex);

// ==========================================================
// 1. КРИПТОГРАФИЯ: SHA-256 + СЛЯП RSA ПОДПИС (АНОНИМНОСТ)
// ==========================================================
internal static class Crypto
{
    public static readonly string ZeroHash = new('0', 64);

    public static string Sha256Hex(string text)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    public static string RandomHex(int byteCount)
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(byteCount)).ToLowerInvariant();

    public static string ComputeBlockHash(
        int index, string previousHash, string timestamp,
        string token, string blindSignature, string choice, string receiptHash)
        => Sha256Hex($"{index}|{previousHash}|{timestamp}|{token}|{blindSignature}|{choice}|{receiptHash}");

    public static string ComputeBlockHash(Block b)
        => ComputeBlockHash(b.Index, b.PreviousHash, b.Timestamp, b.Token, b.BlindSignature, b.Choice, b.ReceiptHash);

    public static Block CreateGenesisBlock()
    {
        const string ts = "2027-01-01 00:00:00 UTC";
        string hash = ComputeBlockHash(0, ZeroHash, ts, "GENESIS", "", "GENESIS", "GENESIS");
        return new Block(0, ZeroHash, ts, "GENESIS", "", "GENESIS", "GENESIS", hash);
    }

    public static (BigInteger E, BigInteger N, BigInteger D) GenerateRsaKeys(int bits = 2048)
    {
        using RSA rsa = RSA.Create(bits);
        RSAParameters p = rsa.ExportParameters(includePrivateParameters: true);
        return (
            new BigInteger(p.Exponent!, isUnsigned: true, isBigEndian: true),
            new BigInteger(p.Modulus!, isUnsigned: true, isBigEndian: true),
            new BigInteger(p.D!, isUnsigned: true, isBigEndian: true));
    }

    public static BigInteger HashToField(string token, BigInteger n)
        => new BigInteger(SHA256.HashData(Encoding.UTF8.GetBytes(token)), isUnsigned: true, isBigEndian: true) % n;

    public static BigInteger GenerateBlindingFactor(BigInteger n)
    {
        int len = n.GetByteCount(isUnsigned: true);
        while (true)
        {
            var r = new BigInteger(RandomNumberGenerator.GetBytes(len), isUnsigned: true, isBigEndian: true) % n;
            if (r > 1 && BigInteger.GreatestCommonDivisor(r, n) == 1)
                return r;
        }
    }

    public static BigInteger Blind(BigInteger m, BigInteger r, BigInteger e, BigInteger n)
        => (m * BigInteger.ModPow(r, e, n)) % n;

    public static BigInteger SignBlinded(BigInteger blindedMsg, BigInteger d, BigInteger n)
        => BigInteger.ModPow(blindedMsg, d, n);

    public static BigInteger Unblind(BigInteger blindedSig, BigInteger r, BigInteger n)
        => (blindedSig * ModInverse(r, n)) % n;

    public static bool VerifyBlindSignature(string token, string signatureHex, BigInteger e, BigInteger n)
    {
        try
        {
            BigInteger sig = HexToBigInt(signatureHex);
            if (sig <= 0 || sig >= n) return false;
            return BigInteger.ModPow(sig, e, n) == HashToField(token, n);
        }
        catch { return false; }
    }

    public static string BigIntToHex(BigInteger value)
        => Convert.ToHexString(value.ToByteArray(isUnsigned: true, isBigEndian: true)).ToLowerInvariant();

    public static BigInteger HexToBigInt(string hex)
    {
        string clean = hex.Trim();
        if (clean.Length == 0) throw new FormatException("Празен hex.");
        if (clean.Length % 2 == 1) clean = "0" + clean;
        return new BigInteger(Convert.FromHexString(clean), isUnsigned: true, isBigEndian: true);
    }

    private static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        BigInteger m0 = m, x0 = 0, x1 = 1;
        a %= m;
        if (a < 0) a += m;
        while (a > 1)
        {
            BigInteger q = a / m;
            (m, a) = (a % m, m);
            (x0, x1) = (x1 - q * x0, x0);
        }
        return x1 < 0 ? x1 + m0 : x1;
    }
}

// ==========================================================
// 2. РЕГИСТРАТОР (ЗНАЕ КОЙ Е ВЗЕЛ БИЛЕТ, НО НЕ ЗНАЕ ГЛАСА)
// ==========================================================
internal sealed class Registrar
{
    private readonly string _keysFile;
    private readonly string _votersFile;
    private readonly JsonSerializerOptions _jsonOpts;
    private readonly HashSet<string> _issuedVoters = new(StringComparer.OrdinalIgnoreCase);

    public BigInteger E { get; private set; }
    public BigInteger N { get; private set; }
    private BigInteger _d;

    public Registrar(string dataDir, JsonSerializerOptions jsonOpts)
    {
        _jsonOpts = jsonOpts;
        _keysFile = Path.Combine(dataDir, "registrar-keys.json");
        _votersFile = Path.Combine(dataDir, "registrar-voters.json");
        Directory.CreateDirectory(dataDir);
        LoadOrCreate();
    }

    public bool HasAlreadyVoted(string voterId) => _issuedVoters.Contains(voterId.Trim());

    public (bool Ok, BigInteger BlindedSig, string? Error) IssueBlindSignature(string voterId, BigInteger blindedMsg)
    {
        string id = voterId.Trim();
        if (string.IsNullOrWhiteSpace(id))
            return (false, 0, "Празна идентификация.");

        if (_issuedVoters.Contains(id))
            return (false, 0, $"Избирател '{id}' вече е получил анонимен билет (не може да гласува втори път)!");

        if (blindedMsg <= 1 || blindedMsg >= N || BigInteger.GreatestCommonDivisor(blindedMsg, N) != 1)
            return (false, 0, "Невалидно заслепено съобщение.");

        BigInteger sig = Crypto.SignBlinded(blindedMsg, _d, N);

        // Запазваме САМО факта, че избирателят е получил билет — без никаква връзка с гласа му!
        _issuedVoters.Add(id);
        File.WriteAllText(_votersFile, JsonSerializer.Serialize(_issuedVoters.OrderBy(x => x).ToList(), _jsonOpts), new UTF8Encoding(false));
        return (true, sig, null);
    }

    public void Reset()
    {
        _issuedVoters.Clear();
        if (File.Exists(_keysFile)) File.Delete(_keysFile);
        if (File.Exists(_votersFile)) File.Delete(_votersFile);
        LoadOrCreate();
    }

    private void LoadOrCreate()
    {
        if (File.Exists(_keysFile))
        {
            var saved = JsonSerializer.Deserialize<SavedKeys>(File.ReadAllText(_keysFile), _jsonOpts);
            if (saved is not null)
            {
                E = Crypto.HexToBigInt(saved.EHex);
                N = Crypto.HexToBigInt(saved.NHex);
                _d = Crypto.HexToBigInt(saved.DHex);
            }
        }
        else
        {
            (E, N, _d) = Crypto.GenerateRsaKeys(2048);
            var dto = new SavedKeys(Crypto.BigIntToHex(E), Crypto.BigIntToHex(N), Crypto.BigIntToHex(_d));
            File.WriteAllText(_keysFile, JsonSerializer.Serialize(dto, _jsonOpts), new UTF8Encoding(false));
        }

        _issuedVoters.Clear();
        if (File.Exists(_votersFile))
        {
            var list = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_votersFile), _jsonOpts);
            if (list is not null)
            {
                foreach (var v in list)
                    _issuedVoters.Add(v.Trim());
            }
        }
    }
}

// ==========================================================
// 3. ДЕЦЕНТРАЛИЗИРАН ВЪЗЕЛ (СОБСТВЕН JSON ФАЙЛ И ПРОВЕРКА)
// ==========================================================
internal sealed class VotingNode
{
    private readonly JsonSerializerOptions _jsonOpts;
    public string Name { get; }
    public string FilePath { get; }
    public bool IsOnline { get; set; } = true;

    public VotingNode(string name, string filePath, Block genesis, JsonSerializerOptions jsonOpts)
    {
        Name = name;
        FilePath = filePath;
        _jsonOpts = jsonOpts;
        if (!File.Exists(FilePath)) SaveChain([genesis]);
    }

    public void SaveChain(List<Block> chain)
        => File.WriteAllText(FilePath, JsonSerializer.Serialize(chain, _jsonOpts), new UTF8Encoding(false));

    public (bool IsValid, List<Block>? Chain, string? Error) Validate(Block genesis, BigInteger e, BigInteger n)
    {
        if (!File.Exists(FilePath))
            return (false, null, "Липсва файлът на възела.");

        List<Block>? chain;
        try { chain = JsonSerializer.Deserialize<List<Block>>(File.ReadAllText(FilePath), _jsonOpts); }
        catch (Exception ex) { return (false, null, $"Повреден JSON: {ex.Message}"); }

        if (chain is null || chain.Count == 0)
            return (false, null, "Веригата е празна.");

        if (chain[0].Hash != genesis.Hash || chain[0].Index != 0 || chain[0].PreviousHash != Crypto.ZeroHash)
            return (false, chain, "Genesis блокът (#0) е подменен.");

        var usedTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usedReceipts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 1; i < chain.Count; i++)
        {
            var prev = chain[i - 1];
            var cur = chain[i];

            if (cur.Index != i)
                return (false, chain, $"Блок #{cur.Index}: грешен индекс (очакван {i}).");
            if (cur.PreviousHash != prev.Hash)
                return (false, chain, $"Блок #{cur.Index}: скъсана връзка (previousHash не съвпада с блок #{prev.Index}).");
            if (cur.Hash != Crypto.ComputeBlockHash(cur))
                return (false, chain, $"Блок #{cur.Index}: хешът не съвпада — данните в блока са подменени!");
            if (!Crypto.VerifyBlindSignature(cur.Token, cur.BlindSignature, e, n))
                return (false, chain, $"Блок #{cur.Index}: невалиден сляп RSA подпис.");
            if (!usedTokens.Add(cur.Token))
                return (false, chain, $"Блок #{cur.Index}: дублиран токен (двойно гласуване!).");
            if (!usedReceipts.Add(cur.ReceiptHash))
                return (false, chain, $"Блок #{cur.Index}: дублиран Receipt код.");
        }

        return (true, chain, null);
    }
}

// ==========================================================
// 4. ГЛАВНА СИСТЕМА (3 ВЪЗЕЛА, КВОРУМ 2/3)
// ==========================================================
internal sealed class VotingSystem
{
    private readonly Registrar _registrar;
    private readonly Block _genesis;
    private readonly List<VotingNode> _nodes;
    private readonly string[] _candidates =
    [
        "Кандидат А — Прозрачност",
        "Кандидат Б — Иновации",
        "Кандидат В — Сигурност",
        "Празен глас"
    ];

    private const int Quorum = 2;

    public bool IsNode3Online => _nodes[2].IsOnline;

    public VotingSystem(string dataDir, JsonSerializerOptions jsonOpts)
    {
        Directory.CreateDirectory(dataDir);
        _registrar = new Registrar(dataDir, jsonOpts);
        _genesis = Crypto.CreateGenesisBlock();
        _nodes =
        [
            new VotingNode("Node1", Path.Combine(dataDir, "node1.json"), _genesis, jsonOpts),
            new VotingNode("Node2", Path.Combine(dataDir, "node2.json"), _genesis, jsonOpts),
            new VotingNode("Node3", Path.Combine(dataDir, "node3.json"), _genesis, jsonOpts)
        ];
    }

    public string GetQuickStatusLine()
    {
        var (majority, _, count) = FindMajorityChain();
        var parts = _nodes.Select(n =>
        {
            if (!n.IsOnline) return $"{n.Name}: ОФЛАЙН";
            var (valid, chain, _) = n.Validate(_genesis, _registrar.E, _registrar.N);
            if (!valid || chain is null) return $"{n.Name}: ПОДМЕНЕН!";
            if (majority is not null && chain[^1].Hash != majority[^1].Hash) return $"{n.Name}: РАЗКЛОНЕН";
            return $"{n.Name}: OK ({chain.Count - 1} гл.)";
        });
        return string.Join(" | ", parts) + $"  [кворум: {count}/{_nodes.Count}]";
    }

    public void CastVote()
    {
        var (majority, healthyNodes, majorityCount) = FindMajorityChain();
        if (majority is null || majorityCount < Quorum)
        {
            Program.PrintErr($"Няма достатъчно валидни активни възли за кворум ({majorityCount}/{Quorum}).");
            Program.PrintWarn("Използвайте опция 4 (проверка/поправка) или опция 6 (пуснете Node3).");
            return;
        }

        Console.Write("Въведете вашия идентификатор (напр. F10001 или ivan): ");
        string voterId = Console.ReadLine()?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(voterId)) { Program.PrintWarn("Не сте въвели идентификатор."); return; }
        if (_registrar.HasAlreadyVoted(voterId))
        {
            Program.PrintErr($"Грешка: '{voterId}' вече е взел билет и не може да гласува втори път.");
            return;
        }

        Console.WriteLine("\nИзберете кандидат:");
        for (int i = 0; i < _candidates.Length; i++)
            Console.WriteLine($"  {i + 1}. {_candidates[i]}");
        Console.Write($"Избор (1-{_candidates.Length}): ");
        if (!int.TryParse(Console.ReadLine()?.Trim(), out int candIdx) || candIdx < 1 || candIdx > _candidates.Length)
        {
            Program.PrintWarn("Невалиден кандидат.");
            return;
        }
        string choice = _candidates[candIdx - 1];

        // 1) Локален таен token + заслепяване
        string token = Crypto.RandomHex(16);
        BigInteger m = Crypto.HashToField(token, _registrar.N);
        BigInteger r = Crypto.GenerateBlindingFactor(_registrar.N);
        BigInteger mBlinded = Crypto.Blind(m, r, _registrar.E, _registrar.N);

        // 2) Регистраторът подписва m', без да вижда токена или гласа
        var (ok, sBlinded, err) = _registrar.IssueBlindSignature(voterId, mBlinded);
        if (!ok) { Program.PrintErr($"Отказана регистрация: {err}"); return; }

        // 3) Премахваме заслепяването и проверяваме подписа
        string signatureHex = Crypto.BigIntToHex(Crypto.Unblind(sBlinded, r, _registrar.N));
        if (!Crypto.VerifyBlindSignature(token, signatureHex, _registrar.E, _registrar.N))
        {
            Program.PrintErr("Криптографска грешка: слепият подпис не е валиден.");
            return;
        }

        // 4) Разписка (salt остава САМО при избирателя)
        string salt = Crypto.RandomHex(8);
        string receiptHash = Crypto.Sha256Hex($"{token}|{choice}|{salt}");

        // 5) Запис на нов блок във валидното мнозинство от възли
        Block prev = majority[^1];
        string ts = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'");
        int nextIdx = majority.Count;
        string hash = Crypto.ComputeBlockHash(nextIdx, prev.Hash, ts, token, signatureHex, choice, receiptHash);
        var updatedChain = new List<Block>(majority) { new(nextIdx, prev.Hash, ts, token, signatureHex, choice, receiptHash, hash) };

        foreach (var node in healthyNodes)
            node.SaveChain(updatedChain);

        Console.WriteLine();
        Program.PrintOk("ГЛАСЪТ Е ПРИЕТ АНОНИМНО!");
        Console.WriteLine("  [1] Регистраторът отбеляза, че сте гласували, БЕЗ да види токена или избора ви.");
        Console.WriteLine($"  [2] Записан е блок #{nextIdx} от възли: {string.Join(", ", healthyNodes.Select(n => n.Name))} (кворум {healthyNodes.Count}/{_nodes.Count}).");
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("  ЗАПАЗЕТЕ ТЕЗИ ДВЕ СТОЙНОСТИ (за проследяване в опция 2):");
        Console.WriteLine($"    Receipt код : {receiptHash}");
        Console.WriteLine($"    Salt (таен) : {salt}");
        Console.ResetColor();
    }

    public void TrackVote()
    {
        Console.Write("Въведете Receipt кода (целия или поне първите 8 символа): ");
        string query = (Console.ReadLine()?.Trim() ?? "").ToLowerInvariant();
        if (query.Length < 8) { Program.PrintWarn("Въведете поне 8 символа от Receipt кода."); return; }

        Console.Write("Въведете тайния Salt (или Enter за пропуск): ");
        string salt = (Console.ReadLine()?.Trim() ?? "").ToLowerInvariant();
        Console.WriteLine();

        foreach (var node in _nodes)
        {
            if (!node.IsOnline)
            {
                Program.PrintWarn($"  {node.Name}: ОФЛАЙН (не може да бъде проверен в момента).");
                continue;
            }

            var (valid, chain, err) = node.Validate(_genesis, _registrar.E, _registrar.N);
            Block? found = chain?.Skip(1).FirstOrDefault(b => b.ReceiptHash.StartsWith(query, StringComparison.OrdinalIgnoreCase));
            if (found is null)
            {
                if (!valid) Program.PrintErr($"  {node.Name}: ПОВРЕДЕН ({err}) — гласът не е намерен.");
                else Program.PrintWarn($"  {node.Name}: Гласът не е намерен.");
                continue;
            }

            bool saltMatches = string.IsNullOrEmpty(salt) ||
                               Crypto.Sha256Hex($"{found.Token}|{found.Choice}|{salt}") == found.ReceiptHash;

            if (valid && saltMatches)
            {
                Program.PrintOk($"  {node.Name}: ПОТВЪРДЕНО ✓ | Блок #{found.Index} | Избор: \"{found.Choice}\" | Верига: валидна");
                if (!string.IsNullOrEmpty(salt))
                    Console.WriteLine("           Проверка със salt: SHA256(token|choice|salt) съвпада напълно!");
            }
            else
            {
                Program.PrintErr($"  {node.Name}: ВНИМАНИЕ — НЕСЪОТВЕТСТВИЕ! | Блок #{found.Index} | Избор във файла: \"{found.Choice}\"");
                if (!valid) Console.WriteLine($"           Грешка във веригата: {err}");
                if (!saltMatches) Console.WriteLine("           Проверка със salt: НЕ съвпада! Този глас е променен.");
            }
        }
    }

    public void ShowResults()
    {
        var (majority, _, count) = FindMajorityChain();
        if (majority is null) { Program.PrintErr("Няма валидна верига за показване."); return; }

        var votes = majority.Skip(1).ToList();
        Console.WriteLine($"Общо валидни гласове: {votes.Count} (потвърдени от {count}/{_nodes.Count} възела)\n");

        var tallies = _candidates.ToDictionary(c => c, _ => 0);
        foreach (var v in votes)
            tallies[v.Choice] = tallies.TryGetValue(v.Choice, out int cur) ? cur + 1 : 1;

        foreach (var (name, cnt) in tallies)
        {
            int pct = votes.Count > 0 ? (int)Math.Round(cnt * 100.0 / votes.Count) : 0;
            Console.WriteLine($"  {name,-28} {cnt,2} ({pct,3}%)  {new string('#', pct / 5)}");
        }

        Console.WriteLine("\n--- Публичен анонимен регистър (няма имена/факултетни номера!) ---");
        if (votes.Count == 0) { Console.WriteLine("  (Все още няма подадени гласове.)"); return; }

        Console.WriteLine($"  {"Блок",-5} | {"Избор",-26} | {"Receipt (начало)",-16} | {"PrevHash",-8} | {"Hash",-8}");
        Console.WriteLine("  " + new string('-', 76));
        foreach (var b in votes)
            Console.WriteLine($"  #{b.Index,-4} | {b.Choice,-26} | {Short(b.ReceiptHash, 14),-16} | {Short(b.PreviousHash, 8),-8} | {Short(b.Hash, 8),-8}");
    }

    public void CheckNetwork(bool offerRepair)
    {
        var (majority, _, majorityCount) = FindMajorityChain();
        string? majTip = majority?[^1].Hash;
        bool healthy = majority is not null && majorityCount >= Quorum;

        if (healthy) Program.PrintOk($"КОНСЕНСУСЪТ Е ЗДРАВ ({majorityCount}/{_nodes.Count} валидни възела са в съгласие).");
        else Program.PrintErr($"НЯМА ЗДРАВ КВОРУМ ({majorityCount}/{Quorum} нужни валидни възела).");

        Console.WriteLine();
        var needsRepair = new List<VotingNode>();
        foreach (var node in _nodes)
        {
            if (!node.IsOnline)
            {
                Program.PrintWarn($"  [ОФЛАЙН]    {node.Name} ({Path.GetFileName(node.FilePath)})");
                continue;
            }

            var (valid, chain, err) = node.Validate(_genesis, _registrar.E, _registrar.N);
            if (!valid || chain is null)
            {
                Program.PrintErr($"  [ПОДМЕНЕН]  {node.Name} -> {err}");
                needsRepair.Add(node);
            }
            else if (majTip is not null && chain[^1].Hash != majTip)
            {
                Program.PrintWarn($"  [ИЗОСТАНАЛ] {node.Name} -> {chain.Count - 1} гласа (разминава се с мнозинството)");
                needsRepair.Add(node);
            }
            else
            {
                Program.PrintOk($"  [OK]        {node.Name} -> {chain.Count - 1} гласа | Tip: {Short(chain[^1].Hash, 12)}");
            }
        }

        if (offerRepair && healthy && needsRepair.Count > 0 && majority is not null)
        {
            Console.Write("\nИскате ли да поправите/синхронизирате проблемните възли от мнозинството? (d/n): ");
            string ans = (Console.ReadLine()?.Trim() ?? "").ToLowerInvariant();
            if (ans is "d" or "y" or "д" or "da" or "да")
            {
                foreach (var n in needsRepair)
                {
                    n.SaveChain(majority);
                    Program.PrintOk($"  -> {n.Name} е възстановен от валидното мнозинство!");
                }
            }
        }
    }

    public void TamperDemo()
    {
        var (valid, chain, _) = _nodes[1].Validate(_genesis, _registrar.E, _registrar.N);
        if (!valid || chain is null || chain.Count < 2)
        {
            Program.PrintWarn("Първо подайте поне 1 глас от опция 1 (и се уверете, че Node2 е валиден).");
            return;
        }

        Console.WriteLine("Как искате да симулирате атака срещу Node2?");
        Console.WriteLine("  1. Автоматично подмени последния глас в node2.json");
        Console.WriteLine("  2. Покажи пътя до node2.json (за ръчна промяна с Notepad)");
        Console.Write("Избор (1/2): ");
        string mode = Console.ReadLine()?.Trim() ?? "";

        if (mode == "2")
        {
            Console.WriteLine($"\nОтворете файла:\n  {_nodes[1].FilePath}");
            Console.WriteLine("Сменете текста в полето \"Choice\", запазете файла (Ctrl+S), и после изберете опция 4.");
            return;
        }

        var tampered = new List<Block>(chain);
        var last = tampered[^1];
        tampered[^1] = last with { Choice = "ХАКНАТ ИЗБОР" };
        _nodes[1].SaveChain(tampered);

        Console.WriteLine();
        Program.PrintWarn($"Злонамерен админ подмени гласа в блок #{last.Index} на Node2 -> \"ХАКНАТ ИЗБОР\".");
        Console.WriteLine("Пускам проверка на мрежата...\n");
        CheckNetwork(offerRepair: true);
    }

    public void ToggleNode3()
    {
        var n3 = _nodes[2];
        if (n3.IsOnline)
        {
            n3.IsOnline = false;
            Program.PrintWarn("Node3 е СПРЯН (симулиран срив на сървър).");
            Console.WriteLine("Вече можете да гласувате през опция 1 — системата работи с кворум 2/3 (Node1 + Node2).");
        }
        else
        {
            n3.IsOnline = true;
            var (majority, _, count) = FindMajorityChain();
            if (majority is not null && count >= 1)
            {
                var (valid, local, _) = n3.Validate(_genesis, _registrar.E, _registrar.N);
                int before = valid && local is not null ? local.Count - 1 : 0;
                if (!valid || local is null || local[^1].Hash != majority[^1].Hash)
                {
                    n3.SaveChain(majority);
                    int diff = Math.Max(0, (majority.Count - 1) - before);
                    Program.PrintOk($"Node3 отново е ОНЛАЙН и автоматично навакса {diff} пропуснат(и) глас(а)!");
                    return;
                }
            }
            Program.PrintOk("Node3 отново е ОНЛАЙН и е синхронизиран.");
        }
    }

    public void ResetDemo()
    {
        Console.Write("Сигурни ли сте, че искате да изтриете всички гласове и избиратели? (d/n): ");
        string ans = (Console.ReadLine()?.Trim() ?? "").ToLowerInvariant();
        if (ans is not ("d" or "y" or "д" or "da" or "да")) { Console.WriteLine("Отменено."); return; }

        _registrar.Reset();
        foreach (var n in _nodes)
        {
            n.IsOnline = true;
            n.SaveChain([_genesis]);
        }
        Program.PrintOk("Всички данни са изчистени. Можете да започнете ново демо!");
    }

    public void SyncBehindValidNodes()
    {
        var (majority, _, count) = FindMajorityChain();
        if (majority is null || count < Quorum) return;
        foreach (var node in _nodes)
        {
            if (!node.IsOnline) continue;
            var (valid, chain, _) = node.Validate(_genesis, _registrar.E, _registrar.N);
            if (valid && chain is not null && chain.Count < majority.Count)
                node.SaveChain(majority);
        }
    }

    private (List<Block>? MajorityChain, List<VotingNode> HealthyNodes, int MajorityCount) FindMajorityChain()
    {
        var validGroups = new List<(VotingNode Node, List<Block> Chain)>();
        foreach (var node in _nodes)
        {
            if (!node.IsOnline) continue;
            var (valid, chain, _) = node.Validate(_genesis, _registrar.E, _registrar.N);
            if (valid && chain is not null) validGroups.Add((node, chain));
        }

        if (validGroups.Count == 0) return (null, [], 0);

        var topGroup = validGroups
            .GroupBy(x => x.Chain[^1].Hash)
            .OrderByDescending(g => g.Count())
            .ThenByDescending(g => g.Max(x => x.Chain.Count))
            .First();

        var healthy = topGroup.Select(x => x.Node).ToList();
        return (topGroup.First().Chain, healthy, healthy.Count);
    }

    private static string Short(string s, int len) => s.Length <= len ? s : s[..len];
}

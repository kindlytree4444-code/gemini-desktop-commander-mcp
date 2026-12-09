using System.Security.Cryptography;

enum ControlReply { Opened, Reopened, Closed, Matched, Failed, Unlinked, UnlinkFileFailed }

sealed class RegistrationState {
    long openUntil, matchedUntil;
    int failures;
    string? queued;
    public bool Waiting { get; private set; }

    public static string? Normalize(string input) {
        string value = input.Trim(' ', '\t', '\r', '\n');
        return value.Length == 8 && value.All(char.IsAsciiDigit) ? value : null;
    }

    public static ControlReply Classify(string message) => message switch {
        "登録受付を120秒間開きました。" => ControlReply.Opened,
        "同じ接続先の再認可を120秒間開きました。" => ControlReply.Reopened,
        "登録受付を閉じました。" => ControlReply.Closed,
        "保存済みの連携を解除しました。" => ControlReply.Unlinked,
        "連携を解除しましたが、保存ファイルを削除できません。保守担当に知らせてください。" => ControlReply.UnlinkFileFailed,
        "照合成功。自分のブラウザで接続を完了してください。" => ControlReply.Matched,
        "照合できません。必要なら R で再開してください。" => ControlReply.Failed,
        _ => throw new InvalidDataException("登録受付の返答を確認できません。")
    };

    public bool IsOpen(long now) => now < openUntil;
    public bool IsMatched(long now) => now < matchedUntil;
    public bool CanOpen(long now) => !Waiting && !IsOpen(now) && !IsMatched(now);

    public bool Queue(string control, long now) {
        if (Waiting) return false;
        bool allowed = control switch {
            "R" => CanOpen(now),
            "X" or "U" => true,
            _ => IsOpen(now) && Normalize(control) == control
        };
        if (!allowed) return false;
        queued = control;
        Waiting = true;
        return true;
    }

    public string? Take(long now) {
        string? result = queued;
        queued = null;
        if (result?.Length == 8 && !IsOpen(now)) {
            Waiting = false;
            return null;
        }
        return result;
    }

    public void Confirm(string message, long now) {
        switch (Classify(message)) {
            case ControlReply.Opened:
            case ControlReply.Reopened:
                openUntil = now + 120_000;
                matchedUntil = 0;
                failures = 0;
                break;
            case ControlReply.Matched:
                openUntil = 0;
                matchedUntil = now + 100_000;
                break;
            case ControlReply.Closed:
                openUntil = matchedUntil = 0;
                break;
            case ControlReply.Unlinked:
            case ControlReply.UnlinkFileFailed:
                openUntil = matchedUntil = 0;
                failures = 0;
                break;
            case ControlReply.Failed:
                if (++failures >= 3) openUntil = matchedUntil = 0;
                break;
        }
        Waiting = false;
    }
}

sealed class ApprovalChoices {
    public IReadOnlyList<int> Numbers { get; }
    public int Correct { get; }

    public ApprovalChoices() {
        var numbers = new List<int>(3);
        while (numbers.Count < 3) {
            int number = RandomNumberGenerator.GetInt32(10, 100);
            if (!numbers.Contains(number)) numbers.Add(number);
        }
        Numbers = numbers;
        Correct = numbers[RandomNumberGenerator.GetInt32(numbers.Count)];
    }

    public bool Accepts(int? selected, long elapsedMs) =>
        elapsedMs is >= 1_000 and < 30_000 && selected == Correct;
}

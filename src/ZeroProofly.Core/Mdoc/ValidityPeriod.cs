namespace ZeroProofly.Core.Mdoc;

internal sealed record ValidityPeriod(DateTimeOffset Signed, DateTimeOffset ValidFrom, DateTimeOffset ValidUntil)
{
    private const long Week = 604_800;
    private const long FirstMonday = 345_600; // 5 January 1970, in Unix seconds
    private const int MinLifetimeWeeks = 1;
    private const int MaxLifetimeWeeks = 12;
    private static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(5);

    /// <summary>The only dates an issuer may use now.</summary>
    public static ValidityPeriod For(DateTimeOffset now, int lifetimeWeeks)
    {
        if (lifetimeWeeks is < MinLifetimeWeeks or > MaxLifetimeWeeks)
            throw new ArgumentOutOfRangeException(nameof(lifetimeWeeks), "Lifetime must be 1 to 12 weeks.");

        var start = WeekStart(now);
        return new(start, start, start.AddSeconds((1 + lifetimeWeeks) * Week));
    }

    /// <summary>The wallet's check, with 5 minutes allowed at a week boundary.</summary>
    public bool IsExpectedAt(DateTimeOffset now, int lifetimeWeeks) =>
        lifetimeWeeks is >= MinLifetimeWeeks and <= MaxLifetimeWeeks
        && (this == For(now, lifetimeWeeks) || this == For(now - ClockAllowance, lifetimeWeeks) || this == For(now + ClockAllowance, lifetimeWeeks));

    /// <summary>Whether some issuer could have used these dates at some time.</summary>
    internal bool IsWeekly()
    {
        var weeks = (ValidUntil - ValidFrom).TotalDays / 7;
        return Signed == ValidFrom && IsWeekStart(ValidFrom) && IsWeekStart(ValidUntil)
            && weeks is >= 1 + MinLifetimeWeeks and <= 1 + MaxLifetimeWeeks;
    }

    /// <summary>The EU's limit for an age credential from an issuer with an authority (Annex A, section 3.4.3).</summary>
    internal const int MaxAuthorityMonths = 3;

    /// <summary>
    /// The dates of an issuer with an authority's certificate (SPEC.md section 6): from 00:00:00 UTC of today, for whole months. Every credential made on one day
    /// has the same dates, as the EU asks (section 3.4.1).
    /// </summary>
    internal static ValidityPeriod ForDay(DateTimeOffset now, int months)
    {
        if (months is < 1 or > MaxAuthorityMonths) throw new ArgumentOutOfRangeException(nameof(months), "Lifetime must be 1 to 3 months.");
        var day = DayStart(now);
        return new(day, day, day.AddMonths(months));
    }

    /// <summary>Whether <see cref="ForDay"/> could have made these dates on some day.</summary>
    internal bool IsDaily() =>
        Signed == ValidFrom && ValidFrom == DayStart(ValidFrom)
        && Enumerable.Range(1, MaxAuthorityMonths).Any(months => ValidUntil == ValidFrom.AddMonths(months));

    private static DateTimeOffset DayStart(DateTimeOffset time) => new(time.UtcDateTime.Date, TimeSpan.Zero);

    private static bool IsWeekStart(DateTimeOffset time) => time == WeekStart(time);

    private static DateTimeOffset WeekStart(DateTimeOffset time)
    {
        var sinceMonday = time.ToUnixTimeSeconds() - FirstMonday;
        var intoWeek = ((sinceMonday % Week) + Week) % Week; // Also right before 1970.
        return DateTimeOffset.FromUnixTimeSeconds(sinceMonday - intoWeek + FirstMonday);
    }
}

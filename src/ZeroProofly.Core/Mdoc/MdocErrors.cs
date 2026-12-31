namespace ZeroProofly.Core.Mdoc;

internal sealed class MalformedMdocException(string message) : Exception(message);

internal enum ProfileViolation { UnknownField, NotOneClaim, WrongFixedValue, ValueNotTrue, DatesNotWeekly, WrongEncoding }

internal sealed class ProfileViolationException(ProfileViolation reason, string field) : Exception($"{reason}: {field}")
{
    public ProfileViolation Reason { get; } = reason;
}

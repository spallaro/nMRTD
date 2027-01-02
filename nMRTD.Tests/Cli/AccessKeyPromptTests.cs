using nMRTD.Cli;

namespace nMRTD.Tests.Cli;

/// <summary>The access key typed at the prompts, or read from a redirected input.</summary>
public class AccessKeyPromptTests
{
    private readonly StringWriter _messages = new();

    /// <summary>A console on which these keys are typed: \n is Enter and \b is Backspace.</summary>
    private AccessKeyPrompt Typing(string keys)
    {
        var typed = new Queue<char>(keys);
        return new AccessKeyPrompt(() =>
            {
                char c = typed.Dequeue();
                ConsoleKey key = c switch { '\n' => ConsoleKey.Enter, '\b' => ConsoleKey.Backspace, _ => ConsoleKey.NoName };
                return new ConsoleKeyInfo(c, key, shift: false, alt: false, control: false);
            }, TextReader.Null, _messages);
    }

    private AccessKeyPrompt Redirected(string text) => new(null, new StringReader(text), _messages);

    [Fact]
    public void CanIsNotShown()
    {
        Assert.Equal("123456", Typing("123456\n").AskCan());

        Assert.Equal("Card Access Number: ******" + Environment.NewLine, _messages.ToString());
    }

    [Fact]
    public void BackspaceDeletesAndOtherKeysAreIgnored()
    {
        // Backspace with nothing typed, then Escape and an arrow (which has no character).
        Assert.Equal("123456", Typing("\b\u001B\01239\b456\n").AskCan());

        Assert.Equal("Card Access Number: ****\b \b***" + Environment.NewLine, _messages.ToString());
    }

    [Theory]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345A")]
    [InlineData("")]
    public void WrongCanIsAskedAgain(string wrong)
    {
        Assert.Equal("123456", Typing(wrong + "\n123456\n").AskCan());

        Assert.Contains("Not valid: it has 6 digits.", _messages.ToString());
        Assert.DoesNotContain("12345", _messages.ToString());
    }

    [Fact]
    public void MrzIsInCapitals()
    {
        Assert.Equal(("L898902C3", "740812", "120415"), Typing("l898902c3 \n740812\n120415\n").AskMrz());

        Assert.DoesNotContain("898902", _messages.ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("741301")]
    [InlineData("12081974")]
    [InlineData("74/8/2")]
    public void WrongDateIsAskedAgain(string wrong)
    {
        Assert.Equal(("X", "740812", "120415"), Typing($"X\n{wrong}\n740812\n120415\n").AskMrz());

        Assert.Contains("Not valid: it must be a date as yyMMdd.", _messages.ToString());
    }

    /// <summary>A date of birth that is not wholly known has fillers in the MRZ.</summary>
    [Fact]
    public void UnknownPartsOfTheDateOfBirthAreAccepted() =>
        Assert.Equal(("X", "74<<<<", "120415"), Typing("X\n74<<<<\n120415\n").AskMrz());

    [Fact]
    public void RedirectedInputHasAValueOnEachLineAndNoPrompt()
    {
        Assert.Equal(("L898902C3", "740812", "120415"), Redirected("\uFEFFL898902C3\r\n740812\r\n120415\r\n").AskMrz());
        Assert.Equal("123456", Redirected("123456").AskCan());

        Assert.Empty(_messages.ToString());
    }

    [Theory]
    [InlineData("", ExitCodes.MissingAccessKey)]
    [InlineData("98765\n123456", ExitCodes.InvalidArguments)]
    public void RedirectedInputIsNotAskedAgain(string text, int exitCode)
    {
        var error = Assert.Throws<InvalidAccessKeyException>(() => Redirected(text).AskCan());

        Assert.Equal(exitCode, error.ExitCode);
        Assert.DoesNotContain("98765", error.Message);
    }

    [Fact]
    public void OptionsTakeTheAnswers()
    {
        CliOptions can = CliOptions.Parse(["--ask-can"]).Options!;
        Assert.Null(can.AskAccessKey(Typing("123456\n")));
        Assert.Equal("123456", can.Credentials.Can);

        CliOptions mrz = CliOptions.Parse(["--ask-mrz", "--bac"]).Options!;
        Assert.Null(mrz.AskAccessKey(Typing("L898902C3\n740812\n120415\n")));
        Assert.Equal(new BacKey("L898902C3", "740812", "120415"), mrz.Credentials.BacKey);
    }

    [Fact]
    public void OptionsReportAMissingAnswer() =>
        Assert.Equal(ExitCodes.MissingAccessKey, CliOptions.Parse(["--ask-can"]).Options!.AskAccessKey(Redirected(""))!.ExitCode);

    [Fact]
    public void OptionsWithTheAccessKeyAskNothing()
    {
        CliOptions options = CliOptions.Parse(["--can", "123456"]).Options!;

        Assert.Null(options.AskAccessKey(Redirected("")));
        Assert.Equal("123456", options.Credentials.Can);
    }
}

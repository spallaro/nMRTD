using nMRTD.Lds;
using nMRTD.Lds.Icao;
using PersonToNotify = nMRTD.Lds.Icao.DG16File.PersonToNotify;

namespace nMRTD.Tests.Jmrtd.Lds.Icao;

/// <summary>Port of JMRTD's <c>org.jmrtd.lds.icao.DG16FileTest</c> (JMRTD 0.8.11, be9b4459 and 7717b578).</summary>
public class DG16FileTest
{
    /* Doc 9303-10 (8th ed.), Appendix A.6. */
    private const string Smith = "5F50083230303230313031" + "5F5110534D4954483C3C434841524C45533C52"
        + "5F520B3139353235353531323132" + "5F531D313233204D41504C452052443C414E59544F574E3C4D4E3C3535313030";

    private const string Brown = "5F50083230303230333135" + "5F510D42524F574E3C3C4D4152593C4A"
        + "5F520B3134313535353531323132" + "5F5323343920524544574F4F44204C4E3C4F4345414E20425245455A453C43413C3934303030";

    private const string SpecSample = "7081A2" + "020102" + "A14C" + Smith + "A24F" + Brown;

    private static readonly PersonToNotify SmithPerson = new("20020101", "SMITH<<CHARLES<R", "19525551212", "123 MAPLE RD<ANYTOWN<MN<55100");

    private static readonly PersonToNotify BrownPerson = new("20020315", "BROWN<<MARY<J", "14155551212", "49 REDWOOD LN<OCEAN BREEZE<CA<94000");

    [Fact]
    public void read_specSample()
    {
        DG16File file = Read(SpecSample);

        Assert.Equal([SmithPerson, BrownPerson], file.GetPersons());
        Assert.Equal("SMITH<<CHARLES<R", file.GetPersons()[0].GetName());
        Assert.Equal("14155551212", file.GetPersons()[1].GetTelephone());
    }

    [Fact]
    public void encode_specSample()
    {
        var file = new DG16File([SmithPerson, BrownPerson]);

        Assert.Equal(SpecSample, Convert.ToHexString(file.GetEncoded()!));
    }

    [Fact]
    public void read_countInFirstTemplate() =>
        Assert.Equal([SmithPerson, BrownPerson], Read("7081A2" + "A14F" + "020102" + Smith + "A24F" + Brown).GetPersons());

    [Fact]
    public void read_countInSecondTemplate_thrown() =>
        Assert.Throws<IOException>(() => Read("7081A2" + "A14C" + Smith + "A252" + "020102" + Brown));

    [Fact]
    public void read_countMismatch_lenient() =>
        Assert.Single(Read("70" + "51" + "020102" + "A14C" + Smith).GetPersons());

    [Fact]
    public void read_countOfMoreThanOneByte_thrown() =>
        Assert.Throws<IOException>(() => Read("70" + "52" + "02020002" + "A14C" + Smith));

    [Fact]
    public void read_missingAndUnknownFields()
    {
        DG16File file = Read("70" + "12" + "020101" + "A10D" + "5F5103414243" + "5F5401FF" + "5F5300");
        PersonToNotify person = file.GetPersons()[0];

        Assert.Null(person.GetDateRecorded());
        Assert.Equal("ABC", person.GetName());
        Assert.Null(person.GetTelephone());
        Assert.Equal("", person.GetAddress());
    }

    [Fact]
    public void read_unknownPrimitiveDataObject_skipped() =>
        Assert.Single(Read("70" + "55" + "020101" + "5F5401FF" + "A14C" + Smith).GetPersons());

    [Fact]
    public void empty()
    {
        var file = new DG16File([]);

        Assert.Equal("7003020100", Convert.ToHexString(file.GetEncoded()!));
        Assert.Equal(file, Read("7003020100"));
    }

    [Fact]
    public void manyPersons_roundTrip()
    {
        var persons = new List<PersonToNotify>();
        for (int i = 0; i < 200; i++)
        {
            persons.Add(new PersonToNotify("20260101", "PERSON<<" + i, null, null));
        }
        var file = new DG16File(persons);
        DG16File read = Read(Convert.ToHexString(file.GetEncoded()!));

        Assert.Equal(file, read);
        Assert.Equal(file.GetHashCode(), read.GetHashCode());
    }

    [Fact]
    public void templateTags()
    {
        Assert.Equal(0xA1, DG16File.GetTemplateTag(1));
        Assert.Equal(0xBE, DG16File.GetTemplateTag(30));
        Assert.Equal(0xBF1F, DG16File.GetTemplateTag(31));
        Assert.Equal(0xBF7F, DG16File.GetTemplateTag(127));
        Assert.Equal(0xBF8100, DG16File.GetTemplateTag(128));
        Assert.Equal(0xBF817F, DG16File.GetTemplateTag(255));
    }

    [Fact]
    public void tooManyPersons_thrown() =>
        Assert.Throws<ArgumentException>(() => new DG16File(Enumerable.Repeat(SmithPerson, 256).ToList()));

    [Fact]
    public void nullPersons_thrown()
    {
        Assert.Throws<ArgumentException>(() => new DG16File((IList<PersonToNotify>)null!));
        Assert.Throws<ArgumentException>(() => new DG16File([SmithPerson, null!]));
    }

    [Fact]
    public void toStringAndEquals()
    {
        var file = new DG16File([SmithPerson]);

        Assert.Equal("DG16File [PersonToNotify [20020101, SMITH<<CHARLES<R, 19525551212, 123 MAPLE RD<ANYTOWN<MN<55100]]", file.ToString());
        Assert.NotEqual(new DG16File([BrownPerson]), file);
        Assert.False(file.Equals(null));
        Assert.NotEqual(SmithPerson, BrownPerson);
        Assert.False(SmithPerson.Equals((object?)null));
    }

    [Fact]
    public void ldsFileUtil() =>
        Assert.Equal(Read(SpecSample), LDSFileUtil.GetLDSFile(PassportService.EF_DG16, new MemoryStream(Convert.FromHexString(SpecSample))));

    private static DG16File Read(string hex) => new(new MemoryStream(Convert.FromHexString(hex)));
}

using System.Collections.Generic;
using Blast.Core.Interfaces;
using Blast.Core.Objects;
using Blast.Core.Results;

namespace JwtDecode.Fluent.Plugin;

public sealed class JwtDecodeSearchResult : SearchResultBase
{
    public JwtDecodeSearchResult(
        string searchAppName,
        string displayedName,
        string additionalInfo,
        string context,
        string resultType,
        double score,
        IList<ISearchOperation> supportedOperations,
        ICollection<SearchTag> tags,
        string iconGlyph,
        IList<InformationElement> informationElements) : base(
            searchAppName,
            displayedName,
            displayedName,
            resultType,
            score,
            supportedOperations,
            tags)
    {
        DisplayedName = displayedName;
        Context = context;
        IconGlyph = iconGlyph;
        UseIconGlyph = true;
        InformationElements = informationElements;
        SearchObjectId = $"jwt-{resultType}-{displayedName}";
        DisableMachineLearning = true;
        ShouldCacheResult = false;

        if (!string.IsNullOrWhiteSpace(additionalInfo))
        {
            AdditionalInformation = additionalInfo;
            ShowAdditionalInformation = true;
        }
    }

    protected override void OnSelectedSearchResultChanged()
    {
    }
}

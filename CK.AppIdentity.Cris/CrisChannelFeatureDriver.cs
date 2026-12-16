using CK.AppIdentity.TransportLayer;
using CK.Core;
using CK.Cris;
using System.Collections.Generic;

namespace CK.AppIdentity.Cris;

/// <summary>
/// Creates the <see cref="CrisChannelFeature"/> on each remote that has a <see cref="TransportFeature"/>, with the frontier
/// of the remote (see <see cref="CrisChannelConfiguration.Frontier"/>): a remote without a frontier compiled by the build
/// is refused (an error, no channel).
/// </summary>
// The channel exchanges commands, events and results as Json.
[AlsoRegisterType<ICrisCallResult, CommonPocoJsonSupport, ICrisCallEnvelope>]
[PartyFeature( "CrisChannel", OptOut = true )]
[Requires<TransportFeatureDriver>]
[CrisChannelEngine]
public sealed class CrisChannelFeatureDriver : ChannelFeatureDriver<CrisChannelFeature, CrisChannelConfiguration>
{
    readonly PocoDirectory _pocoDirectory;
    readonly IPocoFactory<ICrisResultError> _errorFactory;
    readonly IPocoFactory<ICrisCallResult> _callResultFactory;
    readonly IDIContainer<AppIdentityDIContainerDefinition.Data> _endpoint;
    readonly CrisExecutionHost _executionHost;
    readonly CrisChannelModels _models;
    readonly ICrisChannelReceptionHandler? _receptionHandler;
    readonly IEnumerable<ICrisIncomingCommandTransformer> _incomingTransformers;
    readonly IEnumerable<ICrisForwardedEnvelopeFilter> _forwardedEnvelopeFilters;
    readonly ICrisRoutedCommandSeal? _routedCommandSeal;

    public CrisChannelFeatureDriver( TransportFeatureDriver transport,
                                     PocoDirectory pocoDirectory,
                                     IPocoFactory<ICrisResultError> errorFactory,
                                     IPocoFactory<ICrisCallResult> callResultFactory,
                                     IDIContainer<AppIdentityDIContainerDefinition.Data> endpoint,
                                     CrisExecutionHost executionHost,
                                     CrisDirectory crisDirectory,
                                     IEnumerable<ICrisIncomingCommandTransformer> incomingTransformers,
                                     IEnumerable<ICrisForwardedEnvelopeFilter> forwardedEnvelopeFilters,
                                     ICrisChannelReceptionHandler? receptionHandler = null,
                                     ICrisRoutedCommandSeal? routedCommandSeal = null )
        : base( transport )
    {
        _models = new CrisChannelModels( crisDirectory, pocoDirectory );
        _receptionHandler = receptionHandler;
        _incomingTransformers = incomingTransformers;
        _forwardedEnvelopeFilters = forwardedEnvelopeFilters;
        _routedCommandSeal = routedCommandSeal;
        _pocoDirectory = pocoDirectory;
        _errorFactory = errorFactory;
        _callResultFactory = callResultFactory;
        _endpoint = endpoint;
        _executionHost = executionHost;
    }

    protected override bool TryCreateChannel( FeatureLifetimeContext context, TransportFeature transport, out CrisChannelFeature? channel )
    {
        channel = null;
        var frontier = _models.FindFrontier( context.Monitor, transport.Party, GetModel( transport.Party ) );
        if( frontier == null ) return false;
        channel = new CrisChannelFeature( transport, _pocoDirectory, _errorFactory, _callResultFactory, _executionHost, _endpoint, _models, frontier, _receptionHandler, _incomingTransformers, _forwardedEnvelopeFilters, _routedCommandSeal );
        return true;
    }
}

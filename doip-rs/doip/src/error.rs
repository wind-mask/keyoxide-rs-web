use thiserror::Error;

#[derive(Error, Debug)]
pub enum DoipError {
    #[error("Unkown error")]
    Unknown,

    #[error("Failed to verify claim for reason: {reason:?}")]
    FailedToVerifyClaim { reason: VerificationFailureReasons },

    #[error("Claim could not be matched to any service provider")]
    NoMatchedServiceProviders,

    #[error("Failed to load service provider configs")]
    FailedToLoadServiceProviderConfigs,

    #[error("Failed to adapt service provider to claim")]
    FailedToAdaptServiceProvider,

    #[error("Failed to search for target in proof data")]
    FailedToSearchTargetProofData,
}

#[derive(Debug)]
pub enum VerificationFailureReasons {
    /// All known service providers failed to verify the claim
    KnownServiceProvidersFailed,
    /// The unambiguous service provider failed to verify the claim
    UnambiguousServiceProviderFailed,
}

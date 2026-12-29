/**
 * An admin change or deletion of a client a service account binds (#522): the
 * client is the service account's, which only the operations of service
 * accounts manage. 409, as the database's foreign key would refuse the
 * deletion anyway.
 */
export class ClientOfServiceAccountError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super(
      "The client is a service account's, so it is neither changed nor deleted on its own: disable the service account, or delete it and the client goes with it"
    );
    this.name = 'ClientOfServiceAccountError';
  }
}

/** Why a client is given no service-account role (#1511). */
export type ServiceAccountRoleRefusal =
  | 'metadata_document'
  | 'no_client_credentials_grant'
  | 'admin_service_account';

const SERVICE_ACCOUNT_ROLE_REFUSALS: Readonly<
  Record<ServiceAccountRoleRefusal, string>
> = {
  metadata_document:
    'The client is described by its Client ID Metadata Document, whose host decides its keys and grant types: it is given no service-account role',
  no_client_credentials_grant:
    'The client may not use the client_credentials grant, so no token would carry the role: give it the grant first',
  admin_service_account:
    "The client is a service account's of the admin API, whose tokens are admin tokens and carry no role: grant it an admin role instead",
};

/**
 * A role assigned to a client whose own tokens would never carry it (#1511):
 * `409`, the `conflict` problem document, saying what the client is.
 */
export class ServiceAccountRolesConflictError extends Error {
  readonly refusal: ServiceAccountRoleRefusal;
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(refusal: ServiceAccountRoleRefusal) {
    super(SERVICE_ACCOUNT_ROLE_REFUSALS[refusal]);
    this.refusal = refusal;
    this.name = 'ServiceAccountRolesConflictError';
  }
}

/**
 * A client the admin API may read but not change (ADR-012 Decision 3, issue
 * #632): a client registered from a Client ID Metadata Document takes its
 * settings from that document, which every resolution rewrites the row
 * from. A change here would look saved and then be undone, so it is refused:
 * `409`, the `conflict` problem document, naming the document to change
 * instead. Its URL is the client's `client_id`, no secret.
 */
export class ClientManagedByDocumentError extends Error {
  readonly document: string;
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(document: string) {
    super(
      `The client's settings come from its Client ID Metadata Document, ${document}: change the document, not the client`
    );
    this.document = document;
    this.name = 'ClientManagedByDocumentError';
  }
}

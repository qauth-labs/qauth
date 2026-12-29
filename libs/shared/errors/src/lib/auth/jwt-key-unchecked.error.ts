import { JWTInvalidError } from './jwt-invalid.error';

/**
 * An access token whose signature verified, but whose signing key this node
 * cannot check now: its copy of the denylist of retired keys is not current.
 *
 * A {@link JWTInvalidError}, so everything that accepts tokens refuses it. It
 * says nothing about the token, though: a caller that would answer that a
 * token is dead, such as revocation, tells it apart and answers that it could
 * not check.
 */
export class JWTKeyUncheckedError extends JWTInvalidError {
  constructor(
    message = 'Invalid token: its signing key cannot be checked now'
  ) {
    super(message);
    this.name = 'JWTKeyUncheckedError';
    Object.setPrototypeOf(this, JWTKeyUncheckedError.prototype);
  }
}

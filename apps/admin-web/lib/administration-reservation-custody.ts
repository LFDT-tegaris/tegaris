export const administrationReservationKey = 'openpc:administration-reservation-original:v1';
export function administrationReservationPresent() {
  try {
    return localStorage.getItem(administrationReservationKey) !== null;
  } catch {
    return true;
  }
}

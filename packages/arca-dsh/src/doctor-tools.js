// The Arca UI catalog accepts only these card types and plain-data props.
import copy from '../locale/pt-br.json' with { type: 'json' }

export const FAMILY = Object.freeze(['Automagik', 'Genie', 'Omni', 'Mykes'])
export const doctorCopy = Object.freeze(copy)

function card(type, props) {
  return { root: 'card', elements: { card: { type, props, children: [] } } }
}

export function familyMenuCard() {
  return card('FamilyMenuCard', { title: copy.familyTitle, items: [...FAMILY] })
}

export function installProgressCard(progress, status) {
  return card('InstallProgressCard', { title: copy.installTitle, progress, status })
}

export function errorRecoveryCard(zeroCharge) {
  return card('ErrorRecoveryCard', {
    title: copy.errorTitle,
    error: zeroCharge ? copy.errorFailed : copy.errorUnconfirmed,
    recovery: zeroCharge ? copy.retry : copy.retryStatus,
  })
}

export function openProductCard() {
  return card('OpenProductCard', { title: copy.openTitle, product: FAMILY[0], label: copy.openLabel })
}

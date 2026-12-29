import { Button, type ButtonProps } from 'react-aria-components';

import styles from './accessible-button.module.css';

export type AccessibleButtonProps = ButtonProps;

export function AccessibleButton({ className, ...props }: AccessibleButtonProps) {
  return <Button {...props} className={className ?? styles.button} />;
}

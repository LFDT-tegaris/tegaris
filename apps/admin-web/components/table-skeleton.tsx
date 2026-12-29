export function TableSkeleton({ columns, rows = 4 }: { columns: number; rows?: number }) {
  return (
    <tbody aria-label="Loading records">
      {Array.from({ length: rows }, (_, row) => (
        <tr key={row}>
          {Array.from({ length: columns }, (_, column) => (
            <td key={column}>
              <span className={`skeleton skeleton-${(row + column) % 3}`} />
            </td>
          ))}
        </tr>
      ))}
    </tbody>
  );
}

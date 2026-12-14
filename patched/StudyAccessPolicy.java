import java.util.*;

/** Central authorization check (complete mediation). In production this is one PreparedStatement:
 *  SELECT 1 FROM study_assignments WHERE study_uid = ? AND doctor_id = ?  */
public final class StudyAccessPolicy {
    private final Map<String, Set<Integer>> assignments;
    public StudyAccessPolicy(Map<String, Set<Integer>> assignments) { this.assignments = assignments; }

    /** Deny by default: only an explicitly assigned doctor may view the study. */
    public boolean canView(int doctorId, String studyUid) {
        Set<Integer> allowed = assignments.get(studyUid);
        return allowed != null && allowed.contains(doctorId);
    }
}

package org.springframework.samples.petclinic.customers.web;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

/** Test gadget: running readObject means the app deserialized an attacker-chosen class. */
public class Gadget04 implements Serializable {
    public static volatile boolean triggered;

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        triggered = true;
    }
}
